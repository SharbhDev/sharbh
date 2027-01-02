//! Command palette filtering and action dispatch for [`SharbhDesktopView`]
//! (`design/reliability.md` Phase 3 Slice 2).

use crate::daemon::{DesktopDaemonClient, DesktopLiveAction, DesktopLiveResult};
use crate::gpui_app::{MainStageOverlay, ReviewSubTab, SettingsSection, SharbhDesktopView};
use crate::zed_delta::UiDeltaAuthor;
use crate::zed_runtime::DapStepAction;
use srx_editor::{KeymapMode, TextBuffer};
use srx_kit::{PartRegion, SurfaceError, WorkspaceMode};
use srx_proto::{SessionSpawnReq, SessionWriteReq};

fn derive_frontier_id_16(kind: &str, raw: &str) -> [u8; 16] {
    let trimmed = raw.trim();
    if trimmed.len() == 32
        && !trimmed
            .chars()
            .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
    {
        let mut parsed = [0u8; 16];
        let mut ok = true;
        for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            if let Ok(pair) = std::str::from_utf8(chunk)
                && let Ok(byte) = u8::from_str_radix(pair, 16)
            {
                parsed[i] = byte;
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            return parsed;
        }
    }
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"srx.frontier.id.v1\0");
    hasher.update(kind.as_bytes());
    hasher.update(b"\0");
    hasher.update(trimmed.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn frontier_now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

impl SharbhDesktopView {
    /// Returns filtered `(label, shortcut_or_hint, icon_name)` rows for the `Cmd+K` palette.
    pub fn filtered_palette_entries(&self) -> Vec<(String, String, &'static str)> {
        self.filter_palette_entries_for_query(&self.palette_query)
    }

    /// Returns filtered `(label, shortcut_or_hint, icon_name)` rows for an explicit Quick Access query.
    pub fn filter_palette_entries_for_query(
        &self,
        query: &str,
    ) -> Vec<(String, String, &'static str)> {
        let raw = query.trim();
        if raw.starts_with("srx-ref://") {
            return if srx_kit::SrxRefUri::parse(raw).is_ok() {
                vec![(raw.to_owned(), "Jump Ref".to_owned(), "code")]
            } else {
                vec![(raw.to_owned(), "Invalid Ref".to_owned(), "shield")]
            };
        }
        let (prefix, rest) = srx_kit::parse_quick_access_query(query);
        if prefix == srx_kit::QuickAccessPrefix::GotoLine {
            let trimmed = rest.trim();
            if let Ok(line_no) = trimmed.parse::<usize>()
                && line_no > 0
            {
                return vec![(
                    format!("Go to Line {line_no}"),
                    "Goto Line".to_owned(),
                    "code",
                )];
            }
            return vec![("Go to Line 1".to_owned(), "Goto Line".to_owned(), "code")];
        }
        if prefix == srx_kit::QuickAccessPrefix::DocSymbol {
            let needle = rest.trim().to_ascii_lowercase();
            let mut syms = Vec::new();
            if let Some(doc) = &self.workspace.active_doc {
                for seg in doc.breadcrumbs() {
                    if needle.is_empty() || seg.to_ascii_lowercase().contains(&needle) {
                        syms.push((seg, "Goto Symbol".to_owned(), "list"));
                    }
                }
                for (ln, text) in doc.visible_lines(0, 64) {
                    let t = text.trim();
                    if (t.starts_with("fn ")
                        || t.starts_with("pub fn ")
                        || t.starts_with("struct ")
                        || t.starts_with("pub struct ")
                        || t.starts_with("enum ")
                        || t.starts_with("pub enum "))
                        && (needle.is_empty() || t.to_ascii_lowercase().contains(&needle))
                    {
                        let label =
                            format!("L{}: {}", ln + 1, t.chars().take(48).collect::<String>());
                        syms.push((label, "Goto Symbol".to_owned(), "list"));
                        if syms.len() >= 18 {
                            break;
                        }
                    }
                }
            }
            return syms;
        }
        let q = rest.trim().to_ascii_lowercase();
        let commands: &[(&str, &str, &str)] = &[
            ("New Interactive Terminal", "Cmd+T", "terminal"),
            ("Toggle Terminal Split", "Cmd+\\", "split-h"),
            ("Toggle Left Rail", "Cmd+B", "panel-left"),
            ("View: Toggle Tab Strip Orientation", "Workbench", "split-h"),
            (
                "View: Toggle Tab Strip Auto-Hide",
                "Workbench",
                "panel-left",
            ),
            ("Toggle Right Inspector", "Cmd+Shift+I", "panel-right"),
            ("Open Approvals & Gates", "Inspector", "shield"),
            ("Open Diff Review", "Inspector", "diff"),
            ("Open Plan & Board", "Inspector", "layers"),
            ("Open Agent Runs", "Inspector", "play"),
            ("Open Debug Panel", "Debug", "play"),
            ("Open Test Explorer", "Tests", "check"),
            ("Open Notebooks Panel", "Notebooks", "code"),
            ("Open WASI Plugins Panel", "Extensions", "layers"),
            ("Open Plugin Settings", "Settings", "package"),
            ("Open Keybindings & DX", "Settings", "command"),
            ("Settings: Open Profiles & Trust", "Settings", "shield"),
            ("Settings: Import VS Code Config", "Settings", "refresh"),
            ("Settings: Toggle Modified Only", "Settings", "list"),
            ("Settings: Toggle Raw View", "Settings", "code"),
            ("Marketplace: Browse Verified Hub Catalog", "Hub", "layers"),
            ("Open Settings (Themes, Fonts, CVD)", "Cmd+,", "settings"),
            ("Toggle Approval Capsule", "Alt+A", "shield"),
            ("Switch to ThreadFirst Mode", "Mode", "chat"),
            ("Switch to IdeFull Mode", "Mode", "code"),
            ("Open Proposals", "View", "layers"),
            ("> Board", "View", "layers"),
            ("> Roadmap", "View", "layers"),
            ("> Proposals", "View", "layers"),
            ("> Report", "View", "file"),
            ("> Eval", "View", "check"),
            ("Open Pairing Console", "Settings", "shield"),
            ("Open Diagnostics & Report", "Settings", "alert"),
            ("Open Report Composer", "Settings", "alert"),
            ("View: Toggle Zen Mode", "Zen", "maximize"),
            ("View: Toggle Minimap", "View", "list"),
            ("View: Toggle Breadcrumbs", "View", "list"),
            ("View: Toggle Sticky Scroll", "View", "list"),
            ("View: Toggle Outline", "View", "list"),
            ("Diff: Toggle Multi-File Diff", "Diff", "diff"),
            ("Panel: Terminal", "Terminal", "terminal"),
            ("Panel: Problems", "Problems", "alert"),
            ("Panel: Output", "Output", "list"),
            ("Panel: Debug Console", "Debug", "terminal"),
            ("Panel: Tasks", "Tasks", "play"),
            ("Panel: Processes", "Processes", "layers"),
            ("Sidebar: Explorer", "Sidebar", "folder"),
            ("Sidebar: Search", "Sidebar", "search"),
            ("Sidebar: Source Control", "Sidebar", "git-branch"),
            ("Sidebar: Run & Debug", "Sidebar", "play"),
            ("Sidebar: Testing", "Sidebar", "check"),
            ("Sidebar: Extensions", "Sidebar", "package"),
            ("Preview: Markdown Sync", "Preview", "code"),
            ("Preview: Visual PDF", "Preview", "file"),
            ("Preview: Media Carousel", "Preview", "file"),
            ("Preview: Simple Browser", "Preview", "globe"),
            ("View: Toggle Centered Layout", "Layout", "maximize"),
            ("Layout: Save Current Named Layout", "Layout", "layers"),
            ("Layout: Restore Named Layout", "Layout", "layers"),
            ("Layout: Delete Named Layout", "Layout", "trash-2"),
            ("Editor: Resolve Conflict (Ours)", "Merge", "check"),
            ("Editor: Resolve Conflict (Theirs)", "Merge", "check"),
            ("Editor: Resolve Conflict (Both)", "Merge", "check"),
            ("Editor: Next Merge Conflict", "Merge", "alert"),
            ("Editor: Previous Merge Conflict", "Merge", "alert"),
            ("Git: Next Hunk", "F7", "git-branch"),
            ("Git: Previous Hunk", "Shift+F7", "git-branch"),
            ("Git: Revert Hunk at Cursor", "Git", "history"),
            ("Editor: Toggle Hunk Diff", "Git", "git-branch"),
            ("History: Record Local Snapshot", "History", "history"),
            ("History: Restore Previous Snapshot", "History", "history"),
            ("Diff: Toggle Multi-File Review", "Diff", "layers"),
            ("Timeline: Refresh File Timeline", "History", "history"),
            ("SCM: Filter Commit Graph", "Git", "git-branch"),
            ("LSP: Start Language Server", "LSP", "cpu"),
            ("LSP: Hover", "K", "eye"),
            ("LSP: Go to Definition", "F12", "arrow-right"),
            ("LSP: Find References", "Shift+F12", "list"),
            ("LSP: Rename Symbol", "Rename", "code"),
            ("LSP: Signature Help", "Sig", "code"),
            ("LSP: Inlay Hints", "Hints", "eye"),
            ("LSP: Trigger Completion", "Ctrl+Space", "code"),
            ("LSP: Accept Completion", "Enter", "check"),
            ("LSP: Refresh Diagnostics", "Problems", "alert"),
            ("LSP: Next Diagnostic", "F8", "alert"),
            ("LSP: Previous Diagnostic", "Shift+F8", "alert"),
            ("LSP: Code Actions", "Cmd+.", "check"),
            ("LSP: Apply Code Action", "Apply", "check"),
            ("LSP: Apply Rename", "Apply", "check"),
            ("LSP: Document Symbols", "Cmd+Shift+O", "list"),
            ("LSP: Workspace Symbols", "Cmd+Alt+O", "list"),
            ("LSP: Call Hierarchy", "Call", "list"),
            ("LSP: Type Hierarchy", "Type", "list"),
            ("Search: Project Search", "Cmd+Shift+F", "search"),
            ("Search: Clear Project Search", "Search", "x"),
            ("Search: Replace All in Project", "Replace", "search"),
            ("LSP: Format Document", "Shift+Alt+F", "code"),
            ("LSP: Dismiss Popups", "LSP", "x"),
            ("Preview: PDF Next Page", "Preview", "chevron-right"),
            ("Preview: PDF Prev Page", "Preview", "chevron-left"),
            ("Preview: PDF Zoom In", "Preview", "plus"),
            ("Preview: PDF Zoom Out", "Preview", "minus"),
            ("Preview: PDF Reset Zoom", "Preview", "rotate-ccw"),
            ("Preview: Next Media Item", "Preview", "chevron-right"),
            ("Preview: Previous Media Item", "Preview", "chevron-left"),
            ("Preview: Toggle Markdown Sync", "Preview", "refresh"),
            ("Workspace: Toggle Trust", "Trust", "shield"),
            ("Profile: Cycle Active Profile", "Profile", "layers"),
            ("Tests: Toggle Watch Mode", "Tests", "refresh"),
            ("Output: Clear Active Channel", "Output", "x"),
            ("Output: Cycle Min Log Level", "Output", "list"),
            ("Notebook: Close Notebook", "Notebook", "x"),
            ("Marketplace: Clear Search", "Marketplace", "x"),
            ("Editor: Pin / Unpin Active Tab", "Tab", "layers"),
            ("Editor: Split Group Vertical", "Split", "split-v"),
            ("Cycle Color Theme", "Appearance", "refresh"),
            ("Toggle CVD-Safe Palette", "Accessibility", "shield"),
            ("Set Morph Level", "Fidelity", "layers"),
            ("Quota: Open Popover", "Quota", "gauge"),
            ("Morph Level: Auto", "Fidelity", "layers"),
            ("Morph Level: Flat (F2)", "Fidelity", "layers"),
            ("Morph Level: Balanced (F3)", "Fidelity", "layers"),
            ("Morph Level: Full (F4)", "Fidelity", "layers"),
            ("Sync Daemon State", "srxd", "refresh"),
            ("Editor: Undo", "Cmd+Z", "undo"),
            ("Editor: Redo", "Cmd+Shift+Z", "redo"),
            ("Editor: Toggle Fold", "Fold", "chevron-right"),
            ("Editor: Fold Current", "Cmd+Alt+[", "chevron-right"),
            ("Editor: Unfold Current", "Cmd+Alt+]", "chevron-down"),
            ("Editor: Fold Level 1", "Fold", "chevron-right"),
            ("Editor: Fold Level 2", "Cmd+K Cmd+2", "chevron-right"),
            ("Editor: Fold Level 3", "Cmd+K Cmd+3", "chevron-right"),
            ("Editor: Fold All", "Fold", "chevron-right"),
            ("Editor: Unfold All", "Fold", "chevron-down"),
            ("Editor: Close Tab", "Cmd+W", "x"),
            ("Editor: Close Other Tabs", "Tab", "x"),
            ("Editor: Reopen Closed Tab", "Cmd+Shift+T", "undo"),
            ("Editor: Move Tab Left", "Tab", "chevron-left"),
            ("Editor: Move Tab Right", "Tab", "chevron-right"),
            ("Editor: Keymap Standard", "Keymap", "code"),
            ("Editor: Keymap Sublime", "Keymap", "code"),
            ("Editor: Show Sublime Snippets", "Sublime", "code"),
            ("Editor: Show Sublime Color Scheme", "Sublime", "eye"),
            ("Editor: Clear Sublime Color Scheme", "Sublime", "x"),
            ("Editor: Reload Sublime Bundle", "Sublime", "refresh"),
            ("Editor: Add Next Match", "Cmd+D", "plus"),
            ("Editor: Skip Next Match", "Cmd+K Cmd+D", "chevron-right"),
            ("Editor: Select All Matches", "Cmd+Ctrl+G", "layers"),
            ("Editor: Split Selection into Lines", "Cmd+Shift+L", "list"),
            ("Editor: Reindent", "Sublime", "code"),
            ("Editor: Wrap Paragraph", "Sublime", "code"),
            ("Editor: Permute Lines (Sort)", "Sublime", "list"),
            ("Editor: Toggle Line Comment", "Cmd+/", "code"),
            ("Editor: Duplicate Line or Selection", "Cmd+Shift+D", "plus"),
            ("Editor: Delete Line", "Ctrl+Shift+K", "trash"),
            ("Editor: Swap Line Up", "Alt+Up", "chevron-up"),
            ("Editor: Swap Line Down", "Alt+Down", "chevron-down"),
            ("Editor: Insert Line After", "Cmd+Enter", "plus"),
            ("Editor: Insert Line Before", "Cmd+Shift+Enter", "plus"),
            ("Editor: Indent Lines", "Cmd+]", "chevron-right"),
            ("Editor: Outdent Lines", "Cmd+[", "chevron-left"),
            ("Editor: Join Lines", "Sublime", "list"),
            ("Editor: Find Next Match", "Cmd+G", "chevron-down"),
            ("Editor: Find Previous Match", "Cmd+Shift+G", "chevron-up"),
            ("Editor: Expand Selection to Line", "Cmd+L", "list"),
            (
                "Editor: Expand Selection to Brackets",
                "Ctrl+Shift+M",
                "code",
            ),
            ("Editor: Jump to Matching Bracket", "Ctrl+M", "code"),
            ("Editor: Add Cursor Above", "Ctrl+Shift+Up", "chevron-up"),
            (
                "Editor: Add Cursor Below",
                "Ctrl+Shift+Down",
                "chevron-down",
            ),
            ("Editor: Upper Case", "Cmd+K Cmd+U", "code"),
            ("Editor: Lower Case", "Cmd+K Cmd+L", "code"),
            ("Editor: Title Case", "Sublime", "code"),
            ("Editor: Swap Case", "Sublime", "code"),
            ("Editor: Transpose", "Ctrl+T", "code"),
            ("Editor: Sort Lines", "F9", "list"),
            ("Editor: Reverse Lines", "Sublime", "list"),
            ("Editor: Unique Lines", "Sublime", "list"),
            ("Editor: Delete to End of Line", "Cmd+K Cmd+K", "trash"),
            (
                "Editor: Delete to Beginning of Line",
                "Cmd+K Cmd+Backspace",
                "trash",
            ),
            ("Editor: Copy", "Cmd+C", "code"),
            ("Editor: Cut", "Cmd+X", "trash"),
            ("Editor: Paste", "Cmd+V", "plus"),
            ("Editor: Paste from History", "Cmd+K Cmd+V", "history"),
            ("Editor: Find and Replace", "Cmd+H", "search"),
            ("Editor: Replace Next", "Cmd+Alt+E", "search"),
            ("Editor: Replace All", "Sublime", "search"),
            ("Editor: Toggle Find Regex", ".*", "search"),
            ("Editor: Toggle Find Case Sensitive", "Aa", "search"),
            ("Editor: Toggle Find Whole Word", "\\b", "search"),
            ("Editor: Toggle Replace Preserve Case", "Ab", "search"),
            ("Editor: Goto Symbol", "Cmd+R", "code"),
            ("Editor: Goto Line", "Ctrl+G", "list"),
            ("Navigate: Jump Back", "Ctrl+-", "chevron-left"),
            ("Navigate: Jump Forward", "Ctrl+Shift+-", "chevron-right"),
            ("Navigate: Switch Header / Source", "Alt+O", "file"),
            ("Editor: Subword Left", "Ctrl+Alt+Left", "chevron-left"),
            ("Editor: Subword Right", "Ctrl+Alt+Right", "chevron-right"),
            ("Search: Replace in Files", "Cmd+Shift+H", "search"),
            ("Editor: Toggle Block Comment", "Cmd+Alt+/", "code"),
            (
                "Editor: Expand Selection to Indentation",
                "Cmd+Alt+J",
                "list",
            ),
            ("Editor: Expand Selection to Quotes", "Cmd+Alt+'", "code"),
            ("File: Save All", "Cmd+Alt+S", "file"),
            ("File: Revert File", "File", "undo"),
            ("Editor: Close All Tabs", "Cmd+K Cmd+W", "x"),
            ("File: Copy File Path", "File", "file"),
            ("File: Copy Relative Path", "File", "file"),
            ("File: New Untitled File", "Cmd+N", "file"),
            ("View: Center Cursor", "Cmd+K Cmd+C", "eye"),
            ("View: Scroll Line Up", "Ctrl+Alt+Up", "chevron-up"),
            ("View: Scroll Line Down", "Ctrl+Alt+Down", "chevron-down"),
            ("Editor: Delete Word Left", "Alt+Backspace", "trash"),
            ("Editor: Delete Word Right", "Alt+Delete", "trash"),
            ("Editor: Delete Subword Left", "Ctrl+Alt+Backspace", "trash"),
            ("Editor: Delete Subword Right", "Ctrl+Alt+Delete", "trash"),
            ("Editor: Use Selection for Find", "Cmd+E", "search"),
            ("Editor: Use Selection for Replace", "Cmd+Shift+E", "search"),
            ("Editor: Quick Find Under Cursor", "Cmd+Alt+G", "search"),
            ("Editor: Select All Bookmarks", "Alt+F2", "layers"),
            ("Editor: Invert Selection", "Sublime", "code"),
            ("Editor: Expand Selection to Paragraph", "Sublime", "list"),
            (
                "Editor: Insert Sequential Numbers (1..N)",
                "Sublime",
                "list",
            ),
            ("Editor: Sort Lines (Case Insensitive)", "Sublime", "list"),
            ("Editor: Sort Lines Descending", "Sublime", "list"),
            ("Editor: Close Tabs to the Right", "Tab", "x"),
            ("Editor: Close Unmodified Tabs", "Tab", "x"),
            ("Editor: Set Mark", "Cmd+K Space", "layers"),
            ("Editor: Select to Mark", "Cmd+K Cmd+A", "code"),
            ("Editor: Delete to Mark", "Sublime", "trash"),
            ("Editor: Swap with Mark", "Cmd+K Cmd+X", "refresh"),
            ("Editor: Clear Mark", "Cmd+K Cmd+G", "x"),
            ("Editor: Paste and Indent", "Cmd+Shift+V", "code"),
            ("Editor: Close Tag", "Alt+.", "code"),
            ("Editor: Expand Selection to Tag", "Cmd+Shift+A", "code"),
            ("Editor: Convert to snake_case", "Sublime", "code"),
            ("Editor: Convert to camelCase", "Sublime", "code"),
            ("Editor: Convert to PascalCase", "Sublime", "code"),
            ("Editor: Convert to kebab-case", "Sublime", "code"),
            ("Editor: Remove Empty Lines", "Sublime", "list"),
            ("Editor: Close Tabs to the Left", "Tab", "x"),
            ("Editor: Wrap Selection With Tag", "Alt+Shift+W", "code"),
            ("Editor: Flip Selection Anchor/Head", "Sublime", "refresh"),
            ("Editor: Align Multi-Cursor Columns", "Sublime", "layout"),
            ("Editor: Sort Lines (Natural)", "Sublime", "list"),
            ("Editor: Collapse Blank Lines", "Sublime", "list"),
            ("Editor: Increment Number", "Sublime", "plus"),
            ("Editor: Decrement Number", "Sublime", "minus"),
            ("View: Ruler 80", "Sublime", "layout"),
            ("View: Ruler 100", "Sublime", "layout"),
            ("View: Ruler 120", "Sublime", "layout"),
            ("View: Ruler Off", "Sublime", "x"),
            ("Editor: Evaluate Arithmetic", "Sublime", "code"),
            ("Editor: Unwrap Paragraph", "Sublime", "code"),
            ("Editor: Sort Lines by Length", "Sublime", "list"),
            ("Editor: Trim Leading Whitespace", "Sublime", "trash"),
            ("Editor: Remove Last Cursor", "Sublime", "minus"),
            ("File: Copy File Name", "File", "file"),
            ("Editor: Shuffle Lines", "Sublime", "list"),
            ("Editor: Expand Selection to Word", "Sublime", "code"),
            ("Editor: Encode Base64", "Sublime", "code"),
            ("Editor: Decode Base64", "Sublime", "code"),
            ("Editor: URL Encode", "Sublime", "code"),
            ("Editor: URL Decode", "Sublime", "code"),
            ("Editor: HTML Encode", "Sublime", "code"),
            ("Editor: HTML Decode", "Sublime", "code"),
            ("Editor: Select All", "Sublime", "code"),
            (
                "Editor: Single Selection (Collapse Cursors)",
                "Sublime",
                "minus",
            ),
            ("Editor: Convert to CONSTANT_CASE", "Sublime", "code"),
            ("Editor: Convert to dot.case", "Sublime", "code"),
            ("Editor: JSON Escape", "Sublime", "code"),
            ("Editor: JSON Unescape", "Sublime", "code"),
            ("Editor: Word Count", "Sublime", "file"),
            ("Editor: ROT13", "Sublime", "code"),
            ("Editor: Encode Hex", "Sublime", "code"),
            ("Editor: Decode Hex", "Sublime", "code"),
            ("Editor: Reverse Selection Characters", "Sublime", "code"),
            ("Editor: Unique Lines (Case Insensitive)", "Sublime", "list"),
            ("Editor: Keep Duplicate Lines", "Sublime", "list"),
            ("Editor: Cycle Quotes (\" / ' / `)", "Sublime", "code"),
            ("Editor: Collapse Whitespace", "Sublime", "trash"),
            ("Editor: Delete Bookmarked Lines", "Sublime", "trash"),
            ("Editor: Invert Bookmarks", "Sublime", "list"),
            ("Editor: Convert to path/case", "Sublime", "code"),
            ("Editor: Convert to Sentence case", "Sublime", "code"),
            ("Editor: Convert to Train-Case", "Sublime", "code"),
            (
                "Editor: Sort Lines by Length (Descending)",
                "Sublime",
                "list",
            ),
            ("Editor: Sort Lines (Numeric)", "Sublime", "list"),
            ("Editor: Unique Adjacent Lines", "Sublime", "list"),
            ("Editor: Unwrap Enclosing Delimiters", "Sublime", "code"),
            ("Editor: Toggle Word", "Sublime", "refresh"),
            ("Editor: Sort Selections", "Sublime", "list"),
            ("Editor: Reverse Selections", "Sublime", "list"),
            ("Editor: Delete Unbookmarked Lines", "Sublime", "trash"),
            ("Editor: JSON Pretty Print", "Sublime", "code"),
            ("Editor: JSON Minify", "Sublime", "code"),
            ("Editor: JSON Sort Keys", "Sublime", "code"),
            ("Editor: Unicode Escape", "Sublime", "code"),
            ("Editor: Unicode Unescape", "Sublime", "code"),
            ("Editor: Strip ANSI Escapes", "Sublime", "trash"),
            ("Editor: Trim Lines", "Sublime", "trash"),
            ("Editor: Number Lines", "Sublime", "list"),
            ("Editor: Strip Line Numbers", "Sublime", "list"),
            ("Editor: Toggle Trailing Comma", "Sublime", "code"),
            ("Editor: Toggle Trailing Semicolon", "Sublime", "code"),
            ("Editor: Align on =", "Sublime", "code"),
            ("Editor: Align on :", "Sublime", "code"),
            ("Editor: Copy Bookmarked Lines", "Sublime", "list"),
            ("Editor: Quote Lines (Double)", "Sublime", "code"),
            ("Editor: Quote Lines (Single)", "Sublime", "code"),
            ("Editor: Join Lines with Comma", "Sublime", "code"),
            ("Editor: Split Lines on Comma", "Sublime", "code"),
            ("Editor: BLAKE3 Hash", "Sublime", "code"),
            ("Editor: Slugify", "Sublime", "code"),
            ("Editor: Regex Escape", "Sublime", "code"),
            ("Editor: Base64URL Encode", "Sublime", "code"),
            ("Editor: Base64URL Decode", "Sublime", "code"),
            ("Editor: Unique Selections", "Sublime", "list"),
            ("Editor: Cycle Brackets", "Sublime", "code"),
            ("Editor: Trim Selections", "Sublime", "trash"),
            ("Editor: Cut Bookmarked Lines", "Sublime", "trash"),
            ("Editor: Unquote Lines", "Sublime", "code"),
            ("Editor: Split Lines on Whitespace", "Sublime", "code"),
            ("Editor: Toggle Bullet List", "Sublime", "list"),
            ("Editor: Toggle Todo Checkbox", "Sublime", "list"),
            ("Editor: Shell Quote", "Sublime", "code"),
            ("Editor: Strip HTML Tags", "Sublime", "trash"),
            ("Editor: Normalize Whitespace", "Sublime", "trash"),
            ("Editor: Query String to JSON", "Sublime", "code"),
            ("Editor: JSON to Query String", "Sublime", "code"),
            ("Editor: Drop Empty Selections", "Sublime", "trash"),
            ("Editor: Rotate Selections Forward", "Sublime", "refresh"),
            ("Editor: Rotate Selections Backward", "Sublime", "refresh"),
            ("Editor: Wrap with Parentheses", "Sublime", "code"),
            ("Editor: Wrap with Brackets", "Sublime", "code"),
            ("Editor: Wrap with Braces", "Sublime", "code"),
            ("Editor: Wrap with Backticks", "Sublime", "code"),
            (
                "Editor: Sort Lines Desc (Case Insensitive)",
                "Sublime",
                "list",
            ),
            ("Editor: Sort Lines (Natural Desc)", "Sublime", "list"),
            ("Editor: Quote Lines (Backtick)", "Sublime", "code"),
            ("Editor: Join Lines with Space", "Sublime", "code"),
            ("Editor: Decimal to Hex", "Sublime", "code"),
            ("Editor: Hex to Decimal", "Sublime", "code"),
            ("Editor: Decimal to Binary", "Sublime", "code"),
            ("Editor: Binary to Decimal", "Sublime", "code"),
            ("Editor: ASCII Fold", "Sublime", "code"),
            ("Editor: CSV Escape", "Sublime", "code"),
            ("Editor: Shrink Selections", "Sublime", "chevron-left"),
            ("Editor: Expand Selections", "Sublime", "chevron-right"),
            ("Editor: Keep First Cursor", "Sublime", "list"),
            ("Editor: Keep Last Cursor", "Sublime", "list"),
            ("Editor: Sort Lines (Numeric Desc)", "Sublime", "list"),
            ("Editor: Sort Lines by Word Count", "Sublime", "list"),
            ("Editor: Keep Unique Lines Only", "Sublime", "list"),
            ("Editor: Join Lines with Tab", "Sublime", "code"),
            ("Editor: CSV Unescape", "Sublime", "code"),
            ("Editor: Decimal to Octal", "Sublime", "code"),
            ("Editor: Octal to Decimal", "Sublime", "code"),
            ("Editor: SQL Escape", "Sublime", "code"),
            ("Editor: SQL Unescape", "Sublime", "code"),
            ("Editor: Strip Punctuation", "Sublime", "trash"),
            ("Editor: Select Line Contents", "Sublime", "code"),
            ("Editor: Select to Line Start", "Sublime", "chevron-left"),
            ("Editor: Select to Line End", "Sublime", "chevron-right"),
            ("Editor: Duplicate Selections", "Sublime", "plus"),
            (
                "Editor: Sort Lines by Word Count Descending",
                "Sublime",
                "list",
            ),
            ("Editor: Split Lines on Semicolon", "Sublime", "code"),
            ("Editor: Join Lines with Semicolon", "Sublime", "code"),
            ("Editor: Toggle Markdown Blockquote", "Sublime", "code"),
            ("Editor: XML Escape", "Sublime", "code"),
            ("Editor: XML Unescape", "Sublime", "code"),
            ("Editor: Strip Digits", "Sublime", "trash"),
            ("Editor: Keep Digits Only", "Sublime", "code"),
            ("Editor: Reverse Words", "Sublime", "refresh"),
            ("Editor: Strip Markdown Formatting", "Sublime", "trash"),
            (
                "Editor: Select to Beginning of File",
                "Sublime",
                "chevron-left",
            ),
            ("Editor: Select to End of File", "Sublime", "chevron-right"),
            (
                "Editor: Collapse Selections to Start",
                "Sublime",
                "chevron-left",
            ),
            (
                "Editor: Collapse Selections to End",
                "Sublime",
                "chevron-right",
            ),
            ("Editor: Split Lines on Pipe", "Sublime", "code"),
            ("Editor: Join Lines with Pipe", "Sublime", "code"),
            ("Editor: Sort Lines by Last Word", "Sublime", "list"),
            (
                "Editor: Trim Leading and Trailing Blank Lines",
                "Sublime",
                "trash",
            ),
            ("Editor: Escape C String", "Sublime", "code"),
            ("Editor: Unescape C String", "Sublime", "code"),
            ("Editor: ROT47", "Sublime", "refresh"),
            ("Editor: Strip Non-ASCII Characters", "Sublime", "trash"),
            ("Editor: Collapse Spaces per Line", "Sublime", "code"),
            ("Editor: Reverse Characters per Line", "Sublime", "refresh"),
            (
                "Editor: Wrap Selections with Double Quotes",
                "Sublime",
                "code",
            ),
            (
                "Editor: Wrap Selections with Single Quotes",
                "Sublime",
                "code",
            ),
            (
                "Editor: Wrap Selections with Angle Brackets",
                "Sublime",
                "code",
            ),
            ("Editor: Drop First Cursor", "Sublime", "list"),
            (
                "Editor: Sort Lines by Last Word Descending",
                "Sublime",
                "list",
            ),
            ("Editor: Split Lines on Tab", "Sublime", "code"),
            ("Editor: Toggle Markdown Numbered List", "Sublime", "list"),
            ("Editor: Sort Lines by File Extension", "Sublime", "list"),
            ("Editor: Hex to Binary", "Sublime", "code"),
            ("Editor: Binary to Hex", "Sublime", "code"),
            ("Editor: Strip Control Characters", "Sublime", "trash"),
            ("Editor: Keep Letters Only", "Sublime", "code"),
            ("Editor: Keep Alphanumeric Only", "Sublime", "code"),
            ("Editor: Sort Words per Line", "Sublime", "list"),
            ("Editor: Keep Even Cursors", "Sublime", "list"),
            ("Editor: Keep Odd Cursors", "Sublime", "list"),
            ("Editor: Align Lines on Pipe", "Sublime", "code"),
            ("Editor: Align Lines on Comma", "Sublime", "code"),
            (
                "Editor: Sort Lines by File Extension Descending",
                "Sublime",
                "list",
            ),
            ("Editor: Split Lines on Colon", "Sublime", "code"),
            ("Editor: Join Lines with Colon", "Sublime", "code"),
            ("Editor: Double Space Lines", "Sublime", "list"),
            ("Editor: Octal to Hex", "Sublime", "code"),
            ("Editor: Hex to Octal", "Sublime", "code"),
            ("Editor: Octal to Binary", "Sublime", "code"),
            ("Editor: Binary to Octal", "Sublime", "code"),
            ("Editor: Unique Words per Line", "Sublime", "list"),
            ("Editor: Sort Words per Line Descending", "Sublime", "list"),
            ("Editor: Split Selections into Words", "Sublime", "code"),
            (
                "Editor: Split Selections into Characters",
                "Sublime",
                "code",
            ),
            ("Editor: Toggle Trailing Colon", "Sublime", "code"),
            ("Editor: Toggle Trailing Period", "Sublime", "code"),
            (
                "Editor: Convert Indentation to Spaces",
                "Sublime",
                "chevron-right",
            ),
            (
                "Editor: Convert Indentation to Tabs",
                "Sublime",
                "chevron-left",
            ),
            ("Editor: Detect Indentation", "Sublime", "search"),
            ("Editor: Toggle Line Ending (LF/CRLF)", "Sublime", "refresh"),
            ("Editor: Trim Trailing Whitespace", "Sublime", "trash"),
            ("Editor: Ensure Final Newline", "Sublime", "plus"),
            ("View: Toggle Word Wrap", "Alt+Z", "code"),
            ("View: Toggle Sidebar", "Cmd+B", "layout"),
            ("Editor: Keymap Vim", "Keymap", "code"),
            ("Editor: Keymap Helix", "Keymap", "code"),
            (
                "View: Toggle Distraction-Free Mode",
                "Shift+F11",
                "maximize",
            ),
            ("Editor: Toggle Bookmark", "Cmd+F2", "layers"),
            ("Editor: Next Bookmark", "F2", "chevron-down"),
            ("Editor: Previous Bookmark", "Shift+F2", "chevron-up"),
            ("Editor: Clear Bookmarks", "Cmd+Shift+F2", "x"),
            ("Editor: Soft Undo", "Cmd+U", "undo"),
            ("Editor: Soft Redo", "Cmd+Shift+U", "redo"),
            ("Editor: Toggle Macro Recording", "Ctrl+Q", "play"),
            ("Editor: Play Last Macro", "Ctrl+Shift+Q", "play"),
            ("Tools: Open File", "Cmd+P", "file"),
            ("Tools: Review", "Drawer", "diff"),
            ("Tools: Terminal", "Cmd+J", "terminal"),
            ("Tools: Browser", "Drawer", "globe"),
            ("Tools: Media", "Drawer", "eye"),
            ("Tools: Plugins", "Drawer", "layers"),
            ("Tools: Background Tasks", "Drawer", "play"),
            ("Tools: Block Stack", "Drawer", "layers"),
            ("Workspace: Split Pane Right", "Cmd+Shift+\\", "split-h"),
            ("Workspace: Split Pane Down", "Split", "split-v"),
            ("Workspace: Close Pane", "Split", "x"),
            ("Workspace: Focus Next Pane", "Cmd+K Right", "panel-right"),
            ("Workspace: Focus Previous Pane", "Cmd+K Left", "panel-left"),
            ("Workspace: Toggle Zoom", "Split", "maximize"),
            ("Workspace: Grow Left Rail", "Resize", "panel-left"),
            ("Workspace: Shrink Left Rail", "Resize", "panel-left"),
            ("Workspace: Grow Right Inspector", "Resize", "panel-right"),
            ("Workspace: Shrink Right Inspector", "Resize", "panel-right"),
            ("Workspace: Reset All Pane Splits", "Resize", "refresh"),
            ("Editor: Next Tab", "Tab", "chevron-right"),
            ("Editor: Previous Tab", "Tab", "chevron-left"),
            ("Workspace: Toggle Bottom Dock", "Dock", "terminal"),
            ("Workspace: Toggle Outline", "Outline", "list"),
            (
                "Agent: Cycle Profile (Write/Ask/Minimal)",
                "Agent",
                "shield",
            ),
            ("Edit Prediction: Accept Full", "Tab", "check"),
            ("Edit Prediction: Dismiss", "Esc", "x"),
            ("Debug: Continue", "F5", "play"),
            ("Debug: Pause", "F6", "alert"),
            ("Debug: Step Over", "F10", "play"),
            ("Debug: Step Into", "F11", "arrow-right"),
            ("Debug: Step Out", "Shift+F11", "arrow-left"),
            ("Debug: Stop", "Shift+F5", "x"),
            ("Debug: Toggle Breakpoint", "F9", "alert"),
            ("Debug: Evaluate Expression", "Eval", "code"),
            ("Debug: Refresh Stack & Variables", "Refresh", "refresh"),
            ("Debug: Clear Console", "Debug", "trash-2"),
            ("Debug: Clear Breakpoints", "Debug", "trash-2"),
            ("REPL: Grant Trust", "Trust", "shield"),
            ("REPL: Run Active Cell", "REPL", "terminal"),
            ("REPL: Run Selection", "REPL", "play"),
            ("REPL: Interrupt Kernel", "REPL", "x"),
            ("REPL: Restart Kernel", "REPL", "refresh"),
            ("REPL: Clear Outputs", "REPL", "trash-2"),
            ("REPL: Revoke Trust", "REPL", "shield"),
            ("REPL: Next Cell", "REPL", "chevron-down"),
            ("REPL: Previous Cell", "REPL", "chevron-up"),
            ("Tests: Discover in Active File", "Tests", "refresh"),
            ("Tests: Run All", "Tests", "play"),
            ("Tests: Run Failed", "Tests", "play"),
            ("Tests: Filter All", "Tests", "filter"),
            ("Tests: Filter Failed", "Tests", "filter"),
            ("Tests: Filter Passed", "Tests", "filter"),
            ("Remote: List Sessions", "SSH/WSL", "globe"),
            ("Remote: Connect Session", "Remote", "globe"),
            ("Remote: Disconnect Session", "Remote", "x"),
            ("Remote: Forward Port", "Remote", "globe"),
            ("Extensions: Manage WASI Plugins", "WASI", "layers"),
            ("Extensions: Enable All WASI Plugins", "WASI", "check"),
            ("Extensions: Disable All WASI Plugins", "WASI", "x"),
            ("Collab: Follow / Unfollow Peer", "P2P", "users"),
            ("Collab: Toggle Call Mute", "Audio", "mic"),
            ("Collab: Toggle Call Deafen", "Audio", "mic"),
            ("Collab: Join Room", "P2P", "users"),
            ("Collab: Leave Room", "P2P", "users"),
            ("Collab: Sync Peer Cursors", "P2P", "refresh"),
            ("Collab: Copy P2P Invite", "P2P", "users"),
            ("Collab: Add P2P Peer", "P2P", "users"),
            ("Collab: Create Channel", "Collab", "chat"),
            ("Collab: Switch Channel", "Collab", "chat"),
            ("Collab: Toggle Screen Share", "P2P", "monitor"),
            ("Collab: Set Self-Hosted Relay", "P2P", "globe"),
            ("Replay: Inspect Tape", "ADR-0038", "refresh"),
            ("Outbox: List Entries", "ADR-0038", "shield"),
            ("Outbox: Discard Siblings", "ADR-0038", "trash"),
            ("Cache: Explain Prefix", "ADR-0038", "gauge"),
            ("Rules: List Local AST Guards", "ADR-0038", "check"),
            ("Rules: Inspect", "ADR-0038", "eye"),
            ("Rules: Promote", "ADR-0038", "check"),
            ("Rules: Quarantine", "ADR-0038", "shield"),
            ("OpenCode: Toggle Steer / Queue", "Inbox", "chat"),
            ("OpenCode: Toggle Diff Unified / Split", "Diff", "diff"),
            ("OpenCode: Toggle Thinking Blocks", "Timeline", "eye"),
            ("OpenCode: Cycle Reasoning Effort", "Model", "cpu"),
            ("OpenCode: Cycle Agent Mode", "Agent", "cpu"),
            ("OpenCode: Stage / Clear Revert", "Revert", "undo"),
            ("OpenCode: Next DX Tip", "DX", "alert"),
            ("OpenCode: New Chat Session", "Session", "chat"),
            ("OpenCode: Fork Active Session", "Session", "chat"),
            (
                "OpenCode: Compact Session (20% Buffer)",
                "Session",
                "layers",
            ),
            ("OpenCode: Interrupt Active Turn", "Session", "alert"),
            (
                "OpenCode: Export Sanitized Snapshot",
                "Session",
                "arrow-right",
            ),
            ("OpenCode: Move Session to Repo", "Session", "arrow-right"),
            ("OpenCode: Archive Active Session", "Session", "alert"),
            ("OpenCode: Generate Mobile Pair QR", "Pairing", "shield"),
            ("OpenCode: Sync srxd State", "Daemon", "refresh"),
            ("OpenCode Settings: General", "General", "settings"),
            ("OpenCode Settings: Appearance", "Theme", "settings"),
            ("OpenCode Settings: Providers", "42 Providers", "settings"),
            ("OpenCode Settings: Models", "Models", "settings"),
            ("OpenCode Settings: Agents", "Modes", "cpu"),
            ("OpenCode Settings: Permissions", "Cedar", "shield"),
            ("OpenCode Settings: Timeline", "Revert", "undo"),
            ("OpenCode Settings: Shortcuts", "Keymap", "code"),
            ("OpenCode Settings: Servers", "Machines", "globe"),
            ("OpenCode Settings: Worktrees", "Git", "git-branch"),
            ("OpenCode Settings: MCP", "Tools", "layers"),
            ("OpenCode Settings: Notifications", "Voice", "alert"),
            ("OpenCode Settings: Secrets", "Keyring", "shield"),
            ("OpenCode Settings: About", "Diagnostics", "alert"),
            ("Thread Hub: New Thread", "T3", "chat"),
            ("Thread Hub: Cycle Provider / Model", "T3", "refresh"),
            ("Thread Hub: Save Turn Checkpoint", "T3", "layers"),
            ("Thread Hub: Revert Latest Checkpoint", "T3", "undo"),
            ("Thread Hub: Handoff to Next Provider", "T3", "arrow-right"),
            ("Thread Hub: Settle Active Thread", "T3", "check"),
            ("Thread Hub: Unsettle Active Thread", "T3", "refresh"),
            ("Thread Hub: Archive Active Thread", "T3", "trash"),
            ("Worktree: Commit Staged Changes", "Git", "check"),
            ("Worktree: Push Branch (Policy-Gated)", "Git", "arrow-right"),
            ("Worktree: Draft Pull Request", "Git", "diff"),
            ("Pairing: Approve Pending Device", "Security", "shield"),
            ("Zed: Toggle Relative Line Numbers", "Style", "list"),
            ("Zed: Toggle Inline Blame", "Delta", "git-branch"),
            ("Zed: Toggle Layout (IDE / Thread)", "Layout", "layers"),
            ("Zed: Toggle Project Panel Dock (Left / Right)", "Layout", "layers"),
            ("Zed: Cycle Base Keymap", "Keymap", "code"),
            ("Zed: Cycle Theme Mode", "Theme", "refresh"),
            ("Zed: Import Workspace Config (.zed)", "Config", "settings"),
            ("Zed: Revoke Workspace Trust", "Trust", "shield"),
            ("Zed: Cycle Soft Wrap", "Style", "code"),
            ("Zed: Cycle Autosave", "Config", "settings"),
            ("Zed: Cycle Format on Save", "Style", "check"),
            ("Zed: Cycle Show Whitespaces", "Style", "list"),
            ("Zed: Cycle Cursor Shape", "Style", "code"),
            ("Zed: Cycle Line Height", "Style", "list"),
            ("Zed: Toggle Hard Tabs", "Style", "code"),
            ("Zed: Toggle Git Gutter", "Git", "git-branch"),
            ("Zed: Toggle Indent Guides", "Style", "list"),
            ("Zed: Toggle Inlay Hints", "Style", "code"),
            ("Zed: Zoom In Font Size", "Cmd+=", "code"),
            ("Zed: Zoom Out Font Size", "Cmd+-", "code"),
            ("Zed: Reset Font Size", "Cmd+0", "code"),
            ("Task: Spawn", "Task", "play"),
            ("Task: Rerun Last", "Task", "refresh"),
            ("Debugger: Start (F4)", "Debug", "alert"),
            ("Editor: Insert Snippet", "Snippet", "code"),
            ("Editor: Inline Assistant Start", "Inline", "code"),
            ("Editor: Inline Assistant Regenerate", "Regen", "refresh"),
            ("Editor: Inline Assistant Accept", "AI", "check"),
            ("Editor: Inline Assistant Reject", "AI", "x"),
            ("Edit Prediction: Accept Next Word", "Alt+Right", "check"),
            ("Edit Prediction: Accept Next Line", "Alt+Down", "check"),
            (
                "Edit Prediction: Toggle Mode (Subtle / Eager)",
                "AI",
                "refresh",
            ),
            ("Agent: Check Tool Policy", "Agent", "shield"),
            ("Agent: Append Transcript Note", "Agent", "chat"),
            ("Agent: Clear Transcript", "Agent", "trash"),
            ("Delta: Fork Virtual Worktree", "Delta", "fork"),
            ("Delta: Switch Virtual Worktree", "Delta", "git-branch"),
            ("Delta: Rewind Virtual Worktree", "Delta", "history"),
            ("Delta: Inspect Agent Blame", "Delta", "git-branch"),
            ("Delta: Add Review Comment", "Delta", "chat"),
            ("Delta: Resolve Review Comment", "Delta", "check"),
            ("Delta: Reopen Latest Comment", "Delta", "refresh"),
            ("Delta: Share Self-Hosted Thread Link", "Delta", "globe"),
            ("Delta: Toggle Embedded Preview", "Delta", "globe"),
            ("Orca: Start Run", "Orca", "play"),
            ("Orca: Create CoW Worktree", "Orca", "layers"),
            ("Orca: Check Selected Run Inbox", "Orca", "chat"),
            ("Orca: Preview Passive orca.yaml Import", "Orca", "refresh"),
            ("Orca: Send Mailbox Message", "Orca", "chat"),
            ("Orca: Create Task", "Orca", "play"),
            ("Orca: Create Decision Gate", "Orca", "shield"),
            ("Review: Toggle Auto-Verified Drawer", "Review", "shield"),
            ("Review: Batch Approve Auto-Verified", "Review", "check"),
            ("Review: Next Walkthrough Step", "Review", "chevron-right"),
            (
                "Review: Previous Walkthrough Step",
                "Review",
                "chevron-left",
            ),
            ("Repro: Open Incident Replay", "Repro", "refresh"),
            ("Repro: Run Offline Replay", "Repro", "play"),
            ("Twin: Spawn Live Incident Twin", "Twin", "play"),
            ("Twin: Diff Snapshots", "Twin", "diff"),
            ("Twin: Stop Live Incident Twin", "Twin", "stop"),
        ];
        let mut out = Vec::new();
        for &(label, hint, glyph) in commands {
            let lbl_lower = label.to_ascii_lowercase();
            let hint_lower = hint.to_ascii_lowercase();
            let prefix_ok = match prefix {
                srx_kit::QuickAccessPrefix::Debug => {
                    lbl_lower.contains("debug") || hint_lower.contains("debug")
                }
                srx_kit::QuickAccessPrefix::Extensions => {
                    lbl_lower.contains("extension")
                        || lbl_lower.contains("plugin")
                        || lbl_lower.contains("marketplace")
                        || hint_lower.contains("ext")
                        || hint_lower.contains("wasi")
                        || hint_lower.contains("hub")
                }
                srx_kit::QuickAccessPrefix::Terminal => {
                    lbl_lower.contains("terminal") || hint_lower.contains("term")
                }
                srx_kit::QuickAccessPrefix::View => {
                    lbl_lower.contains("view")
                        || lbl_lower.contains("open ")
                        || lbl_lower.contains("toggle ")
                        || hint_lower.contains("view")
                }
                _ => true,
            };
            if prefix_ok && (q.is_empty() || lbl_lower.contains(&q) || hint_lower.contains(&q)) {
                out.push((label.to_owned(), hint.to_owned(), glyph));
            }
        }
        if prefix == srx_kit::QuickAccessPrefix::File && !q.is_empty() {
            // Cap file rows on their own count; `out` already holds the matching commands.
            let mut files_added = 0usize;
            for entry in &self.workspace.files {
                if entry.rel_path.to_ascii_lowercase().contains(&q) {
                    out.push((entry.rel_path.clone(), "Open File".to_owned(), "file"));
                    files_added += 1;
                    if files_added >= 18 {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Executes one entry from [`Self::filtered_palette_entries`].
    pub fn execute_palette_index(&mut self, index: usize) {
        let entries = self.filtered_palette_entries();
        let Some((label, hint, _)) = entries.get(index).cloned() else {
            return;
        };
        self.execute_palette_entry(label, hint);
    }

    /// Dispatches one `(label, hint)` command palette entry.
    pub fn execute_palette_entry(&mut self, label: String, hint: String) {
        self.close_overlays();
        if hint == "Jump Ref" {
            let res = self.open_ref_uri(&label).map(|_| ());
            self.apply_action_status(res);
            return;
        }
        if hint == "Invalid Ref" {
            self.status_message = "Rejected invalid srx-ref:// target.".to_owned();
            return;
        }
        if hint == "Open File" {
            let res = self.open_workspace_file(&label);
            self.apply_action_status(res);
            return;
        }
        if hint == "Goto Line" {
            let line_1based = label
                .strip_prefix("Go to Line ")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(1);
            let res = self.select_editor_line(line_1based.saturating_sub(1));
            self.apply_action_status(res);
            return;
        }
        if hint == "Goto Symbol" {
            if let Some(rest) = label.strip_prefix('L')
                && let Some((num, _)) = rest.split_once(':')
                && let Ok(line_1based) = num.trim().parse::<usize>()
            {
                let res = self.select_editor_line(line_1based.saturating_sub(1));
                self.apply_action_status(res);
            } else {
                self.status_message = format!("Symbol: {label}.");
            }
            return;
        }
        match label.as_str() {
            "New Interactive Terminal" => self.new_terminal_and_focus(),
            "Toggle Terminal Split" => {
                self.cycle_center_split();
            }
            "Toggle Left Rail" => {
                self.sidebar_collapsed = !self.sidebar_collapsed;
                if self.shell.layout.mode == WorkspaceMode::ThreadFirst {
                    self.sync_tab_strip_guards();
                    let _ = crate::gpui::tabs::toggle_strip_shortcut(&mut self.tab_strip);
                }
            }
            "View: Toggle Tab Strip Orientation" => {
                let res = self.execute_palette_action("view: toggle tab strip orientation");
                self.apply_action_status(res);
            }
            "View: Toggle Tab Strip Auto-Hide" => {
                let res = self.execute_palette_action("view: toggle tab strip auto-hide");
                self.apply_action_status(res);
            }
            "Toggle Right Inspector" => self.toggle_inspector(None),
            "Open Approvals & Gates" => {
                self.set_drawer_view(srx_kit::ToolId::Review, Some(ReviewSubTab::Approvals));
                self.inspector_open = true;
            }
            "Open Diff Review" => {
                self.set_drawer_view(srx_kit::ToolId::Review, Some(ReviewSubTab::Diff));
                self.inspector_open = true;
                let _ = self.load_active_session_diff();
            }
            "Review: Toggle Auto-Verified Drawer" => {
                self.inspector_open = true;
                let expanded = self.toggle_auto_verified_drawer();
                self.status_message = if expanded {
                    "Auto-Verified drawer expanded.".to_owned()
                } else {
                    "Auto-Verified drawer collapsed.".to_owned()
                };
            }
            "Review: Batch Approve Auto-Verified" => {
                let res = self.batch_approve_auto_verified().map(|_| ());
                self.apply_action_status(res);
            }
            "Review: Next Walkthrough Step" => {
                let step = self.step_review_walkthrough(1);
                self.status_message = format!("Walkthrough step {}.", step + 1);
            }
            "Review: Previous Walkthrough Step" => {
                let step = self.step_review_walkthrough(-1);
                self.status_message = format!("Walkthrough step {}.", step + 1);
            }
            "Repro: Open Incident Replay" => {
                self.set_drawer_view(srx_kit::ToolId::Review, Some(ReviewSubTab::Tests));
                self.inspector_open = true;
                self.status_message = "Opened incident replay view.".to_owned();
            }
            "Repro: Run Offline Replay" => {
                self.status_message = "Incident replay queued (offline airgap-only).".to_owned();
            }
            "Twin: Spawn Live Incident Twin" => {
                self.status_message = "Live incident twin spawn queued (AirgapLocal).".to_owned();
            }
            "Twin: Diff Snapshots" => {
                self.status_message = "Live incident twin snapshot diff requested.".to_owned();
            }
            "Twin: Stop Live Incident Twin" => {
                self.status_message = "Live incident twin stop requested.".to_owned();
            }
            "Open Plan & Board" => {
                self.set_drawer_view(srx_kit::ToolId::Review, Some(ReviewSubTab::Plan));
                self.inspector_open = true;
                let _ = self.load_plan_graph();
            }
            "Open Agent Runs" => {
                self.active_drawer_tool = srx_kit::ToolId::BackgroundTasks;
                self.inspector_open = true;
            }
            "Open Debug Panel" => {
                self.set_drawer_view(srx_kit::ToolId::Review, Some(ReviewSubTab::Debug));
                self.inspector_open = true;
            }
            "Open Test Explorer" => {
                self.set_drawer_view(srx_kit::ToolId::Review, Some(ReviewSubTab::Tests));
                self.inspector_open = true;
            }
            "Open Notebooks Panel" => {
                self.set_drawer_view(srx_kit::ToolId::Review, Some(ReviewSubTab::Notebooks));
                self.inspector_open = true;
            }
            "Open WASI Plugins Panel" => {
                self.active_drawer_tool = srx_kit::ToolId::Plugins;
                self.inspector_open = true;
            }
            "Marketplace: Browse Verified Hub Catalog" => {
                self.active_drawer_tool = srx_kit::ToolId::Plugins;
                self.inspector_open = true;
                self.refresh_marketplace();
            }
            "View: Toggle Zen Mode" => {
                let res = self.toggle_zen_mode().map(|_| ());
                self.apply_action_status(res);
            }
            "View: Toggle Minimap" => {
                let res = self.execute_palette_action("view: toggle minimap");
                self.apply_action_status(res);
            }
            "View: Toggle Breadcrumbs" => {
                let res = self.execute_palette_action("view: toggle breadcrumbs");
                self.apply_action_status(res);
            }
            "View: Toggle Sticky Scroll" => {
                let res = self.execute_palette_action("view: toggle sticky scroll");
                self.apply_action_status(res);
            }
            "View: Toggle Outline" => {
                let res = self.execute_palette_action("view: toggle outline");
                self.apply_action_status(res);
            }
            "Diff: Toggle Multi-File Diff" => {
                let res = self.execute_palette_action("view: toggle multi-file diff");
                self.apply_action_status(res);
            }
            "Panel: Terminal" => {
                let res = self.execute_palette_action("panel: terminal");
                self.apply_action_status(res);
            }
            "Panel: Problems" => {
                let res = self.execute_palette_action("panel: problems");
                self.apply_action_status(res);
            }
            "Panel: Output" => {
                let res = self.execute_palette_action("panel: output");
                self.apply_action_status(res);
            }
            "Panel: Debug Console" => {
                let res = self.execute_palette_action("panel: debug console");
                self.apply_action_status(res);
            }
            "Panel: Tasks" => {
                let res = self.execute_palette_action("panel: tasks");
                self.apply_action_status(res);
            }
            "Panel: Processes" => {
                let res = self.execute_palette_action("panel: processes");
                self.apply_action_status(res);
            }
            "Sidebar: Explorer" => {
                let res = self.execute_palette_action("sidebar: explorer");
                self.apply_action_status(res);
            }
            "Sidebar: Search" => {
                let res = self.execute_palette_action("sidebar: search");
                self.apply_action_status(res);
            }
            "Sidebar: Source Control" => {
                let res = self.execute_palette_action("sidebar: scm");
                self.apply_action_status(res);
            }
            "Sidebar: Run & Debug" => {
                let res = self.execute_palette_action("sidebar: debug");
                self.apply_action_status(res);
            }
            "Sidebar: Testing" => {
                let res = self.execute_palette_action("sidebar: testing");
                self.apply_action_status(res);
            }
            "Sidebar: Extensions" => {
                let res = self.execute_palette_action("sidebar: extensions");
                self.apply_action_status(res);
            }
            "Preview: Markdown Sync" => {
                let res = self.execute_palette_action("preview: markdown sync");
                self.apply_action_status(res);
            }
            "Preview: Visual PDF" => {
                let res = self.execute_palette_action("preview: visual pdf");
                self.apply_action_status(res);
            }
            "Preview: Media Carousel" => {
                let res = self.execute_palette_action("preview: media carousel");
                self.apply_action_status(res);
            }
            "Preview: Simple Browser" => {
                let res = self.execute_palette_action("preview: simple browser");
                self.apply_action_status(res);
            }
            "View: Toggle Centered Layout" => {
                let res = self.execute_palette_action("view: toggle centered layout");
                self.apply_action_status(res);
            }
            "Layout: Save Current Named Layout" => {
                let res = self.execute_palette_action("layout: save current");
                self.apply_action_status(res);
            }
            "Layout: Restore Named Layout" => {
                let res = self.execute_palette_action("layout: restore");
                self.apply_action_status(res);
            }
            "Layout: Delete Named Layout" => {
                let res = self.execute_palette_action("layout: delete");
                self.apply_action_status(res);
            }
            "Editor: Resolve Conflict (Ours)" => {
                let res = self.execute_palette_action("editor: resolve conflict ours");
                self.apply_action_status(res);
            }
            "Editor: Resolve Conflict (Theirs)" => {
                let res = self.execute_palette_action("editor: resolve conflict theirs");
                self.apply_action_status(res);
            }
            "Editor: Resolve Conflict (Both)" => {
                let res = self.execute_palette_action("editor: resolve conflict both");
                self.apply_action_status(res);
            }
            "Editor: Next Merge Conflict" => {
                let res = self.execute_palette_action("editor: next conflict");
                self.apply_action_status(res);
            }
            "Editor: Previous Merge Conflict" => {
                let res = self.execute_palette_action("editor: prev conflict");
                self.apply_action_status(res);
            }
            "Git: Next Hunk" => {
                let res = self.execute_palette_action("editor: next git hunk");
                self.apply_action_status(res);
            }
            "Git: Previous Hunk" => {
                let res = self.execute_palette_action("editor: prev git hunk");
                self.apply_action_status(res);
            }
            "Git: Revert Hunk at Cursor" => {
                let res = self.execute_palette_action("editor: revert git hunk");
                self.apply_action_status(res);
            }
            "Editor: Toggle Hunk Diff" => {
                let res = self.execute_palette_action("editor: toggle hunk diff");
                self.apply_action_status(res);
            }
            "History: Record Local Snapshot" => {
                let res = self.execute_palette_action("history: record snapshot");
                self.apply_action_status(res);
            }
            "History: Restore Previous Snapshot" => {
                let res = self.execute_palette_action("history: restore latest");
                self.apply_action_status(res);
            }
            "Diff: Toggle Multi-File Review" => {
                let res = self.execute_palette_action("diff: toggle multi-file");
                self.apply_action_status(res);
            }
            "Timeline: Refresh File Timeline" => {
                let res = self.execute_palette_action("timeline: refresh");
                self.apply_action_status(res);
            }
            "SCM: Filter Commit Graph" => {
                let res = self.execute_palette_action("scm: filter graph");
                self.apply_action_status(res);
            }
            "LSP: Start Language Server" => {
                let res = self.execute_palette_action("lsp: start server");
                self.apply_action_status(res);
            }
            "LSP: Hover" => {
                let res = self.execute_palette_action("lsp: hover");
                self.apply_action_status(res);
            }
            "LSP: Go to Definition" => {
                let res = self.execute_palette_action("lsp: goto definition");
                self.apply_action_status(res);
            }
            "LSP: Find References" => {
                let res = self.execute_palette_action("lsp: references");
                self.apply_action_status(res);
            }
            "LSP: Rename Symbol" => {
                let res = self.execute_palette_action("lsp: rename");
                self.apply_action_status(res);
            }
            "LSP: Signature Help" => {
                let res = self.execute_palette_action("lsp: signature help");
                self.apply_action_status(res);
            }
            "LSP: Inlay Hints" => {
                let res = self.execute_palette_action("lsp: inlay hints");
                self.apply_action_status(res);
            }
            "LSP: Trigger Completion" => {
                let res = self.execute_palette_action("lsp: completion");
                self.apply_action_status(res);
            }
            "LSP: Accept Completion" => {
                let res = self.execute_palette_action("lsp: accept completion");
                self.apply_action_status(res);
            }
            "LSP: Refresh Diagnostics" => {
                let res = self.execute_palette_action("lsp: diagnostics");
                self.apply_action_status(res);
            }
            "LSP: Next Diagnostic" => {
                let res = self.execute_palette_action("lsp: next diagnostic");
                self.apply_action_status(res);
            }
            "LSP: Previous Diagnostic" => {
                let res = self.execute_palette_action("lsp: prev diagnostic");
                self.apply_action_status(res);
            }
            "LSP: Code Actions" => {
                let res = self.execute_palette_action("lsp: code actions");
                self.apply_action_status(res);
            }
            "LSP: Apply Code Action" => {
                let res = self.execute_palette_action("lsp: apply code action");
                self.apply_action_status(res);
            }
            "LSP: Apply Rename" => {
                let res = self.execute_palette_action("lsp: apply rename");
                self.apply_action_status(res);
            }
            "LSP: Document Symbols" => {
                let res = self.execute_palette_action("lsp: document symbols");
                self.apply_action_status(res);
            }
            "LSP: Workspace Symbols" => {
                let res = self.execute_palette_action("lsp: workspace symbols");
                self.apply_action_status(res);
            }
            "LSP: Call Hierarchy" => {
                let res = self.execute_palette_action("lsp: call hierarchy");
                self.apply_action_status(res);
            }
            "LSP: Type Hierarchy" => {
                let res = self.execute_palette_action("lsp: type hierarchy");
                self.apply_action_status(res);
            }
            "Search: Project Search" => {
                let res = self.execute_palette_action("search: project");
                self.apply_action_status(res);
            }
            "Search: Clear Project Search" => {
                let res = self.execute_palette_action("search: clear");
                self.apply_action_status(res);
            }
            "Search: Replace All in Project" => {
                let res = self.execute_palette_action("search: replace all in project");
                self.apply_action_status(res);
            }
            "LSP: Format Document" => {
                let res = self.execute_palette_action("lsp: format document");
                self.apply_action_status(res);
            }
            "LSP: Dismiss Popups" => {
                let res = self.execute_palette_action("lsp: dismiss popups");
                self.apply_action_status(res);
            }
            "Preview: PDF Next Page" => {
                let res = self.execute_palette_action("preview: pdf next page");
                self.apply_action_status(res);
            }
            "Preview: PDF Prev Page" => {
                let res = self.execute_palette_action("preview: pdf prev page");
                self.apply_action_status(res);
            }
            "Preview: PDF Zoom In" => {
                let res = self.execute_palette_action("preview: pdf zoom in");
                self.apply_action_status(res);
            }
            "Preview: PDF Zoom Out" => {
                let res = self.execute_palette_action("preview: pdf zoom out");
                self.apply_action_status(res);
            }
            "Preview: PDF Reset Zoom" => {
                let res = self.execute_palette_action("preview: pdf reset zoom");
                self.apply_action_status(res);
            }
            "Preview: Next Media Item" => {
                let res = self.execute_palette_action("preview: media next");
                self.apply_action_status(res);
            }
            "Preview: Previous Media Item" => {
                let res = self.execute_palette_action("preview: media prev");
                self.apply_action_status(res);
            }
            "Preview: Toggle Markdown Sync" => {
                let res = self.execute_palette_action("preview: toggle markdown sync");
                self.apply_action_status(res);
            }
            "Workspace: Toggle Trust" => {
                let res = self.execute_palette_action("workspace: toggle trust");
                self.apply_action_status(res);
            }
            "Profile: Cycle Active Profile" => {
                let res = self.execute_palette_action("profile: cycle");
                self.apply_action_status(res);
            }
            "Tests: Toggle Watch Mode" => {
                let res = self.execute_palette_action("tests: toggle watch");
                self.apply_action_status(res);
            }
            "Output: Clear Active Channel" => {
                let res = self.execute_palette_action("output: clear");
                self.apply_action_status(res);
            }
            "Output: Cycle Min Log Level" => {
                let res = self.execute_palette_action("output: cycle level");
                self.apply_action_status(res);
            }
            "Notebook: Close Notebook" => {
                let res = self.execute_palette_action("notebook: close");
                self.apply_action_status(res);
            }
            "Marketplace: Clear Search" => {
                let res = self.execute_palette_action("marketplace: clear search");
                self.apply_action_status(res);
            }
            "Editor: Pin / Unpin Active Tab" => {
                let res = self
                    .shell
                    .dispatch_ide_action(crate::ide::IdeAction::TogglePinActiveTab)
                    .map(|_| ());
                self.apply_action_status(res);
            }
            "Editor: Split Group Vertical" => {
                let res = self
                    .split_editor_pane(srx_kit::PaneSplitAxis::Vertical)
                    .map(|_| ());
                self.apply_action_status(res);
            }
            "Open Settings (Themes, Fonts, CVD)" => self.open_settings(),
            "Toggle Approval Capsule" => self.toggle_approval_capsule(),
            "Switch to ThreadFirst Mode" => {
                self.set_workspace_mode(WorkspaceMode::ThreadFirst);
            }
            "Switch to IdeFull Mode" => {
                self.set_workspace_mode(WorkspaceMode::IdeFull);
            }
            "Open Proposals" | "> Proposals" => {
                self.open_stage_overlay(MainStageOverlay::Proposals);
            }
            "> Board" => self.open_stage_overlay(MainStageOverlay::Board),
            "> Roadmap" => self.open_stage_overlay(MainStageOverlay::Roadmap),
            "> Report" => self.open_stage_overlay(MainStageOverlay::Report),
            "> Eval" => self.open_stage_overlay(MainStageOverlay::Eval),
            "> Roam" => self.roam_open_stage_panel(crate::roam::RoamStagePanel::Home),
            "Open Pairing Console" => self.open_settings_section(SettingsSection::Pairing),
            "Open Diagnostics & Report" => self.open_settings_section(SettingsSection::Diagnostics),
            "Open Report Composer" => self.open_settings_section(SettingsSection::Report),
            "Open Plugin Settings" => self.open_settings_section(SettingsSection::Plugins),
            "Open Keybindings & DX" => self.open_settings_section(SettingsSection::Keybindings),
            "Settings: Open Profiles & Trust" => {
                self.open_settings_section(SettingsSection::ProfilesTrust)
            }
            "Settings: Import VS Code Config" => {
                self.open_settings_section(SettingsSection::ImportVsCode)
            }
            "Settings: Toggle Modified Only" => {
                let on = self.toggle_settings_modified_only();
                self.status_message = format!(
                    "Settings filter: {}.",
                    if on { "modified only" } else { "all" }
                );
            }
            "Settings: Toggle Raw View" => {
                let on = self.toggle_settings_raw_view();
                self.status_message = format!("Settings view: {}.", if on { "raw" } else { "GUI" });
            }
            "Cycle Color Theme" => {
                self.cycle_theme();
            }
            "Toggle CVD-Safe Palette" => {
                self.toggle_cvd_safe();
            }
            "Set Morph Level" => {
                self.open_morph_popover();
            }
            "Quota: Open Popover" => {
                self.open_quota_popover();
            }
            "Morph Level: Auto" => {
                self.apply_morph_slider_change(true, 100, None);
            }
            "Morph Level: Flat (F2)" => {
                self.apply_morph_slider_change(false, 40, Some(srx_proto::FidelityProfile::Flat));
            }
            "Morph Level: Balanced (F3)" => {
                self.apply_morph_slider_change(
                    false,
                    60,
                    Some(srx_proto::FidelityProfile::Balanced),
                );
            }
            "Morph Level: Full (F4)" => {
                self.apply_morph_slider_change(
                    false,
                    srx_proto::FidelityProfile::Layered.default_level_pct(),
                    Some(srx_proto::FidelityProfile::Layered),
                );
            }
            "Sync Daemon State" => self.refresh_daemon(),
            "Editor: Undo" => {
                let res = self.execute_palette_action("editor: undo");
                self.apply_action_status(res);
            }
            "Editor: Redo" => {
                let res = self.execute_palette_action("editor: redo");
                self.apply_action_status(res);
            }
            "Editor: Toggle Fold" => {
                let res = self.execute_palette_action("editor: toggle fold");
                self.apply_action_status(res);
            }
            "Editor: Fold Current" => {
                let res = self.execute_palette_action("editor: fold current");
                self.apply_action_status(res);
            }
            "Editor: Unfold Current" => {
                let res = self.execute_palette_action("editor: unfold current");
                self.apply_action_status(res);
            }
            "Editor: Fold Level 1" => {
                let res = self.execute_palette_action("editor: fold level 1");
                self.apply_action_status(res);
            }
            "Editor: Fold Level 2" => {
                let res = self.execute_palette_action("editor: fold level 2");
                self.apply_action_status(res);
            }
            "Editor: Fold Level 3" => {
                let res = self.execute_palette_action("editor: fold level 3");
                self.apply_action_status(res);
            }
            "Editor: Close Tab" => {
                let res = self.execute_palette_action("editor: close tab");
                self.apply_action_status(res);
            }
            "Editor: Close Other Tabs" => {
                let res = self.execute_palette_action("editor: close other tabs");
                self.apply_action_status(res);
            }
            "Editor: Reopen Closed Tab" => {
                let res = self.execute_palette_action("editor: reopen closed tab");
                self.apply_action_status(res);
            }
            "Editor: Move Tab Left" => {
                let res = self.execute_palette_action("editor: move tab left");
                self.apply_action_status(res);
            }
            "Editor: Move Tab Right" => {
                let res = self.execute_palette_action("editor: move tab right");
                self.apply_action_status(res);
            }
            "Editor: Fold All" => {
                let res = self.execute_palette_action("editor: fold all");
                self.apply_action_status(res);
            }
            "Editor: Unfold All" => {
                let res = self.execute_palette_action("editor: unfold all");
                self.apply_action_status(res);
            }
            "Editor: Keymap Standard" => {
                let res = self.execute_palette_action("editor: keymap standard");
                self.apply_action_status(res);
            }
            "Editor: Keymap Sublime" => {
                let res = self.execute_palette_action("editor: keymap sublime");
                self.apply_action_status(res);
            }
            "Editor: Show Sublime Snippets" => {
                let res = self.execute_palette_action("editor: sublime snippets");
                self.apply_action_status(res);
            }
            "Editor: Show Sublime Color Scheme" => {
                let res = self.execute_palette_action("editor: sublime color scheme");
                self.apply_action_status(res);
            }
            "Editor: Clear Sublime Color Scheme" => {
                let res = self.execute_palette_action("editor: clear sublime color scheme");
                self.apply_action_status(res);
            }
            "Editor: Reload Sublime Bundle" => {
                let res = self.execute_palette_action("editor: reload sublime bundle");
                self.apply_action_status(res);
            }
            "Editor: Add Next Match" => {
                let res = self.execute_palette_action("editor: add next match");
                self.apply_action_status(res);
            }
            "Editor: Skip Next Match" => {
                let res = self.execute_palette_action("editor: skip next match");
                self.apply_action_status(res);
            }
            "Editor: Select All Matches" => {
                let res = self.execute_palette_action("editor: select all matches");
                self.apply_action_status(res);
            }
            "Editor: Split Selection into Lines" => {
                let res = self.execute_palette_action("editor: split selection into lines");
                self.apply_action_status(res);
            }
            "Editor: Reindent" => {
                let res = self.execute_palette_action("editor: reindent");
                self.apply_action_status(res);
            }
            "Editor: Wrap Paragraph" => {
                let res = self.execute_palette_action("editor: wrap paragraph");
                self.apply_action_status(res);
            }
            "Editor: Permute Lines (Sort)" => {
                let res = self.execute_palette_action("editor: permute lines");
                self.apply_action_status(res);
            }
            "Editor: Toggle Line Comment" => {
                let res = self.execute_palette_action("editor: toggle line comment");
                self.apply_action_status(res);
            }
            "Editor: Duplicate Line or Selection" => {
                let res = self.execute_palette_action("editor: duplicate line");
                self.apply_action_status(res);
            }
            "Editor: Delete Line" => {
                let res = self.execute_palette_action("editor: delete line");
                self.apply_action_status(res);
            }
            "Editor: Swap Line Up" => {
                let res = self.execute_palette_action("editor: swap line up");
                self.apply_action_status(res);
            }
            "Editor: Swap Line Down" => {
                let res = self.execute_palette_action("editor: swap line down");
                self.apply_action_status(res);
            }
            "Editor: Insert Line After" => {
                let res = self.execute_palette_action("editor: insert line after");
                self.apply_action_status(res);
            }
            "Editor: Insert Line Before" => {
                let res = self.execute_palette_action("editor: insert line before");
                self.apply_action_status(res);
            }
            "Editor: Indent Lines" => {
                let res = self.execute_palette_action("editor: indent lines");
                self.apply_action_status(res);
            }
            "Editor: Outdent Lines" => {
                let res = self.execute_palette_action("editor: outdent lines");
                self.apply_action_status(res);
            }
            "Editor: Join Lines" => {
                let res = self.execute_palette_action("editor: join lines");
                self.apply_action_status(res);
            }
            "Editor: Find Next Match" => {
                let res = self.execute_palette_action("editor: find next match");
                self.apply_action_status(res);
            }
            "Editor: Find Previous Match" => {
                let res = self.execute_palette_action("editor: find previous match");
                self.apply_action_status(res);
            }
            "Editor: Expand Selection to Line" => {
                let res = self.execute_palette_action("editor: expand selection to line");
                self.apply_action_status(res);
            }
            "Editor: Expand Selection to Brackets" => {
                let res = self.execute_palette_action("editor: expand selection to brackets");
                self.apply_action_status(res);
            }
            "Editor: Jump to Matching Bracket" => {
                let res = self.execute_palette_action("editor: jump to matching bracket");
                self.apply_action_status(res);
            }
            "Navigate: Jump Back" => {
                let res = self.execute_palette_action("navigate: jump back");
                self.apply_action_status(res);
            }
            "Navigate: Jump Forward" => {
                let res = self.execute_palette_action("navigate: jump forward");
                self.apply_action_status(res);
            }
            "Navigate: Switch Header / Source" => {
                let res = self.execute_palette_action("navigate: switch header source");
                self.apply_action_status(res);
            }
            "Editor: Subword Left" => {
                let res = self.execute_palette_action("editor: subword left");
                self.apply_action_status(res);
            }
            "Editor: Subword Right" => {
                let res = self.execute_palette_action("editor: subword right");
                self.apply_action_status(res);
            }
            "Search: Replace in Files" => {
                let res = self.execute_palette_action("find: replace in files");
                self.apply_action_status(res);
            }
            "Editor: Toggle Block Comment" => {
                let res = self.execute_palette_action("editor: toggle block comment");
                self.apply_action_status(res);
            }
            "Editor: Expand Selection to Indentation" => {
                let res = self.execute_palette_action("editor: expand selection to indentation");
                self.apply_action_status(res);
            }
            "Editor: Expand Selection to Quotes" => {
                let res = self.execute_palette_action("editor: expand selection to quotes");
                self.apply_action_status(res);
            }
            "File: Save All" => {
                let res = self.execute_palette_action("file: save all");
                self.apply_action_status(res);
            }
            "File: Revert File" => {
                let res = self.execute_palette_action("file: revert");
                self.apply_action_status(res);
            }
            "Editor: Close All Tabs" => {
                let res = self.execute_palette_action("editor: close all tabs");
                self.apply_action_status(res);
            }
            "File: Copy File Path" => {
                let res = self.execute_palette_action("file: copy path");
                self.apply_action_status(res);
            }
            "File: Copy Relative Path" => {
                let res = self.execute_palette_action("file: copy relative path");
                self.apply_action_status(res);
            }
            "File: New Untitled File" => {
                let res = self.execute_palette_action("workspace: new file");
                self.apply_action_status(res);
            }
            "View: Center Cursor" => {
                let res = self.execute_palette_action("view: center cursor");
                self.apply_action_status(res);
            }
            "View: Scroll Line Up" => {
                let res = self.execute_palette_action("view: scroll line up");
                self.apply_action_status(res);
            }
            "View: Scroll Line Down" => {
                let res = self.execute_palette_action("view: scroll line down");
                self.apply_action_status(res);
            }
            "Editor: Delete Word Left" => {
                let res = self.execute_palette_action("editor: delete word left");
                self.apply_action_status(res);
            }
            "Editor: Delete Word Right" => {
                let res = self.execute_palette_action("editor: delete word right");
                self.apply_action_status(res);
            }
            "Editor: Delete Subword Left" => {
                let res = self.execute_palette_action("editor: delete subword left");
                self.apply_action_status(res);
            }
            "Editor: Delete Subword Right" => {
                let res = self.execute_palette_action("editor: delete subword right");
                self.apply_action_status(res);
            }
            "Editor: Use Selection for Find" => {
                let res = self.execute_palette_action("editor: use selection for find");
                self.apply_action_status(res);
            }
            "Editor: Use Selection for Replace" => {
                let res = self.execute_palette_action("editor: use selection for replace");
                self.apply_action_status(res);
            }
            "Editor: Quick Find Under Cursor" => {
                let res = self.execute_palette_action("editor: quick find");
                self.apply_action_status(res);
            }
            "Editor: Select All Bookmarks" => {
                let res = self.execute_palette_action("editor: select all bookmarks");
                self.apply_action_status(res);
            }
            "Editor: Invert Selection" => {
                let res = self.execute_palette_action("editor: invert selection");
                self.apply_action_status(res);
            }
            "Editor: Expand Selection to Paragraph" => {
                let res = self.execute_palette_action("editor: expand selection to paragraph");
                self.apply_action_status(res);
            }
            "Editor: Insert Sequential Numbers (1..N)" => {
                let res = self.execute_palette_action("editor: insert line numbers");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines (Case Insensitive)" => {
                let res = self.execute_palette_action("editor: sort lines case insensitive");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines Descending" => {
                let res = self.execute_palette_action("editor: sort lines descending");
                self.apply_action_status(res);
            }
            "Editor: Close Tabs to the Right" => {
                let res = self.execute_palette_action("editor: close tabs to right");
                self.apply_action_status(res);
            }
            "Editor: Close Unmodified Tabs" => {
                let res = self.execute_palette_action("editor: close unmodified tabs");
                self.apply_action_status(res);
            }
            "Editor: Set Mark" => {
                let res = self.execute_palette_action("editor: set mark");
                self.apply_action_status(res);
            }
            "Editor: Select to Mark" => {
                let res = self.execute_palette_action("editor: select to mark");
                self.apply_action_status(res);
            }
            "Editor: Delete to Mark" => {
                let res = self.execute_palette_action("editor: delete to mark");
                self.apply_action_status(res);
            }
            "Editor: Swap with Mark" => {
                let res = self.execute_palette_action("editor: swap with mark");
                self.apply_action_status(res);
            }
            "Editor: Clear Mark" => {
                let res = self.execute_palette_action("editor: clear mark");
                self.apply_action_status(res);
            }
            "Editor: Paste and Indent" => {
                let res = self.execute_palette_action("editor: paste and indent");
                self.apply_action_status(res);
            }
            "Editor: Close Tag" => {
                let res = self.execute_palette_action("editor: close tag");
                self.apply_action_status(res);
            }
            "Editor: Expand Selection to Tag" => {
                let res = self.execute_palette_action("editor: expand selection to tag");
                self.apply_action_status(res);
            }
            "Editor: Wrap Selection With Tag" => {
                let res = self.execute_palette_action("editor: wrap with tag");
                self.apply_action_status(res);
            }
            "Editor: Flip Selection Anchor/Head" => {
                let res = self.execute_palette_action("editor: flip selection");
                self.apply_action_status(res);
            }
            "Editor: Align Multi-Cursor Columns" => {
                let res = self.execute_palette_action("editor: align cursors");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines (Natural)" => {
                let res = self.execute_palette_action("editor: sort lines natural");
                self.apply_action_status(res);
            }
            "Editor: Collapse Blank Lines" => {
                let res = self.execute_palette_action("editor: collapse blank lines");
                self.apply_action_status(res);
            }
            "Editor: Increment Number" => {
                let res = self.execute_palette_action("editor: increment number");
                self.apply_action_status(res);
            }
            "Editor: Decrement Number" => {
                let res = self.execute_palette_action("editor: decrement number");
                self.apply_action_status(res);
            }
            "View: Ruler 80" => {
                let res = self.execute_palette_action("view: ruler 80");
                self.apply_action_status(res);
            }
            "View: Ruler 100" => {
                let res = self.execute_palette_action("view: ruler 100");
                self.apply_action_status(res);
            }
            "View: Ruler 120" => {
                let res = self.execute_palette_action("view: ruler 120");
                self.apply_action_status(res);
            }
            "View: Ruler Off" => {
                let res = self.execute_palette_action("view: ruler off");
                self.apply_action_status(res);
            }
            "Editor: Evaluate Arithmetic" => {
                let res = self.execute_palette_action("editor: evaluate arithmetic");
                self.apply_action_status(res);
            }
            "Editor: Unwrap Paragraph" => {
                let res = self.execute_palette_action("editor: unwrap paragraph");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines by Length" => {
                let res = self.execute_palette_action("editor: sort lines by length");
                self.apply_action_status(res);
            }
            "Editor: Trim Leading Whitespace" => {
                let res = self.execute_palette_action("editor: trim leading whitespace");
                self.apply_action_status(res);
            }
            "Editor: Remove Last Cursor" => {
                let res = self.execute_palette_action("editor: pop last cursor");
                self.apply_action_status(res);
            }
            "File: Copy File Name" => {
                let res = self.execute_palette_action("file: copy filename");
                self.apply_action_status(res);
            }
            "Editor: Shuffle Lines" => {
                let res = self.execute_palette_action("editor: shuffle lines");
                self.apply_action_status(res);
            }
            "Editor: Expand Selection to Word" => {
                let res = self.execute_palette_action("editor: expand selection to word");
                self.apply_action_status(res);
            }
            "Editor: Encode Base64" => {
                let res = self.execute_palette_action("editor: encode base64");
                self.apply_action_status(res);
            }
            "Editor: Decode Base64" => {
                let res = self.execute_palette_action("editor: decode base64");
                self.apply_action_status(res);
            }
            "Editor: URL Encode" => {
                let res = self.execute_palette_action("editor: url encode");
                self.apply_action_status(res);
            }
            "Editor: URL Decode" => {
                let res = self.execute_palette_action("editor: url decode");
                self.apply_action_status(res);
            }
            "Editor: HTML Encode" => {
                let res = self.execute_palette_action("editor: html encode");
                self.apply_action_status(res);
            }
            "Editor: HTML Decode" => {
                let res = self.execute_palette_action("editor: html decode");
                self.apply_action_status(res);
            }
            "Editor: Select All" => {
                let res = self.execute_palette_action("editor: select all");
                self.apply_action_status(res);
            }
            "Editor: Single Selection (Collapse Cursors)" => {
                let res = self.execute_palette_action("editor: single selection");
                self.apply_action_status(res);
            }
            "Editor: Convert to CONSTANT_CASE" => {
                let res = self.execute_palette_action("editor: screaming snake case");
                self.apply_action_status(res);
            }
            "Editor: Convert to dot.case" => {
                let res = self.execute_palette_action("editor: dot case");
                self.apply_action_status(res);
            }
            "Editor: JSON Escape" => {
                let res = self.execute_palette_action("editor: json escape");
                self.apply_action_status(res);
            }
            "Editor: JSON Unescape" => {
                let res = self.execute_palette_action("editor: json unescape");
                self.apply_action_status(res);
            }
            "Editor: Word Count" => {
                let res = self.execute_palette_action("editor: word count");
                self.apply_action_status(res);
            }
            "Editor: ROT13" => {
                let res = self.execute_palette_action("editor: rot13");
                self.apply_action_status(res);
            }
            "Editor: Encode Hex" => {
                let res = self.execute_palette_action("editor: hex encode");
                self.apply_action_status(res);
            }
            "Editor: Decode Hex" => {
                let res = self.execute_palette_action("editor: hex decode");
                self.apply_action_status(res);
            }
            "Editor: Reverse Selection Characters" => {
                let res = self.execute_palette_action("editor: reverse chars");
                self.apply_action_status(res);
            }
            "Editor: Unique Lines (Case Insensitive)" => {
                let res = self.execute_palette_action("editor: unique lines case insensitive");
                self.apply_action_status(res);
            }
            "Editor: Keep Duplicate Lines" => {
                let res = self.execute_palette_action("editor: keep duplicate lines");
                self.apply_action_status(res);
            }
            "Editor: Cycle Quotes (\" / ' / `)" => {
                let res = self.execute_palette_action("editor: cycle quotes");
                self.apply_action_status(res);
            }
            "Editor: Collapse Whitespace" => {
                let res = self.execute_palette_action("editor: collapse whitespace");
                self.apply_action_status(res);
            }
            "Editor: Delete Bookmarked Lines" => {
                let res = self.execute_palette_action("editor: delete bookmarked lines");
                self.apply_action_status(res);
            }
            "Editor: Invert Bookmarks" => {
                let res = self.execute_palette_action("editor: invert bookmarks");
                self.apply_action_status(res);
            }
            "Editor: Convert to path/case" => {
                let res = self.execute_palette_action("editor: convert to path case");
                self.apply_action_status(res);
            }
            "Editor: Convert to Sentence case" => {
                let res = self.execute_palette_action("editor: convert to sentence case");
                self.apply_action_status(res);
            }
            "Editor: Convert to Train-Case" => {
                let res = self.execute_palette_action("editor: convert to train case");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines by Length (Descending)" => {
                let res = self.execute_palette_action("editor: sort lines by length descending");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines (Numeric)" => {
                let res = self.execute_palette_action("editor: sort lines numeric");
                self.apply_action_status(res);
            }
            "Editor: Unique Adjacent Lines" => {
                let res = self.execute_palette_action("editor: unique adjacent lines");
                self.apply_action_status(res);
            }
            "Editor: Unwrap Enclosing Delimiters" => {
                let res = self.execute_palette_action("editor: unwrap delimiters");
                self.apply_action_status(res);
            }
            "Editor: Toggle Word" => {
                let res = self.execute_palette_action("editor: toggle word");
                self.apply_action_status(res);
            }
            "Editor: Sort Selections" => {
                let res = self.execute_palette_action("editor: sort selections");
                self.apply_action_status(res);
            }
            "Editor: Reverse Selections" => {
                let res = self.execute_palette_action("editor: reverse selections");
                self.apply_action_status(res);
            }
            "Editor: JSON Pretty Print" => {
                let res = self.execute_palette_action("editor: json pretty");
                self.apply_action_status(res);
            }
            "Editor: JSON Minify" => {
                let res = self.execute_palette_action("editor: json minify");
                self.apply_action_status(res);
            }
            "Editor: JSON Sort Keys" => {
                let res = self.execute_palette_action("editor: json sort keys");
                self.apply_action_status(res);
            }
            "Editor: Unicode Escape" => {
                let res = self.execute_palette_action("editor: unicode escape");
                self.apply_action_status(res);
            }
            "Editor: Unicode Unescape" => {
                let res = self.execute_palette_action("editor: unicode unescape");
                self.apply_action_status(res);
            }
            "Editor: Strip ANSI Escapes" => {
                let res = self.execute_palette_action("editor: strip ansi");
                self.apply_action_status(res);
            }
            "Editor: Trim Lines" => {
                let res = self.execute_palette_action("editor: trim lines");
                self.apply_action_status(res);
            }
            "Editor: Number Lines" => {
                let res = self.execute_palette_action("editor: number lines");
                self.apply_action_status(res);
            }
            "Editor: Strip Line Numbers" => {
                let res = self.execute_palette_action("editor: strip line numbers");
                self.apply_action_status(res);
            }
            "Editor: Toggle Trailing Comma" => {
                let res = self.execute_palette_action("editor: toggle trailing comma");
                self.apply_action_status(res);
            }
            "Editor: Toggle Trailing Semicolon" => {
                let res = self.execute_palette_action("editor: toggle trailing semicolon");
                self.apply_action_status(res);
            }
            "Editor: Align on =" => {
                let res = self.execute_palette_action("editor: align on equals");
                self.apply_action_status(res);
            }
            "Editor: Align on :" => {
                let res = self.execute_palette_action("editor: align on colon");
                self.apply_action_status(res);
            }
            "Editor: Copy Bookmarked Lines" => {
                let res = self.execute_palette_action("editor: copy bookmarked lines");
                self.apply_action_status(res);
            }
            "Editor: Quote Lines (Double)" => {
                let res = self.execute_palette_action("editor: quote lines double");
                self.apply_action_status(res);
            }
            "Editor: Quote Lines (Single)" => {
                let res = self.execute_palette_action("editor: quote lines single");
                self.apply_action_status(res);
            }
            "Editor: Join Lines with Comma" => {
                let res = self.execute_palette_action("editor: join lines comma");
                self.apply_action_status(res);
            }
            "Editor: Split Lines on Comma" => {
                let res = self.execute_palette_action("editor: split lines on comma");
                self.apply_action_status(res);
            }
            "Editor: BLAKE3 Hash" => {
                let res = self.execute_palette_action("editor: blake3 hash");
                self.apply_action_status(res);
            }
            "Editor: Slugify" => {
                let res = self.execute_palette_action("editor: slugify");
                self.apply_action_status(res);
            }
            "Editor: Regex Escape" => {
                let res = self.execute_palette_action("editor: regex escape");
                self.apply_action_status(res);
            }
            "Editor: Base64URL Encode" => {
                let res = self.execute_palette_action("editor: encode base64url");
                self.apply_action_status(res);
            }
            "Editor: Base64URL Decode" => {
                let res = self.execute_palette_action("editor: decode base64url");
                self.apply_action_status(res);
            }
            "Editor: Unique Selections" => {
                let res = self.execute_palette_action("editor: unique selections");
                self.apply_action_status(res);
            }
            "Editor: Cycle Brackets" => {
                let res = self.execute_palette_action("editor: cycle brackets");
                self.apply_action_status(res);
            }
            "Editor: Trim Selections" => {
                let res = self.execute_palette_action("editor: trim selections");
                self.apply_action_status(res);
            }
            "Editor: Cut Bookmarked Lines" => {
                let res = self.execute_palette_action("editor: cut bookmarked lines");
                self.apply_action_status(res);
            }
            "Editor: Unquote Lines" => {
                let res = self.execute_palette_action("editor: unquote lines");
                self.apply_action_status(res);
            }
            "Editor: Split Lines on Whitespace" => {
                let res = self.execute_palette_action("editor: split lines on whitespace");
                self.apply_action_status(res);
            }
            "Editor: Toggle Bullet List" => {
                let res = self.execute_palette_action("editor: toggle bullet list");
                self.apply_action_status(res);
            }
            "Editor: Toggle Todo Checkbox" => {
                let res = self.execute_palette_action("editor: toggle todo checkbox");
                self.apply_action_status(res);
            }
            "Editor: Shell Quote" => {
                let res = self.execute_palette_action("editor: shell quote");
                self.apply_action_status(res);
            }
            "Editor: Strip HTML Tags" => {
                let res = self.execute_palette_action("editor: strip html tags");
                self.apply_action_status(res);
            }
            "Editor: Normalize Whitespace" => {
                let res = self.execute_palette_action("editor: normalize whitespace");
                self.apply_action_status(res);
            }
            "Editor: Query String to JSON" => {
                let res = self.execute_palette_action("editor: query string to json");
                self.apply_action_status(res);
            }
            "Editor: JSON to Query String" => {
                let res = self.execute_palette_action("editor: json to query string");
                self.apply_action_status(res);
            }
            "Editor: Drop Empty Selections" => {
                let res = self.execute_palette_action("editor: drop empty selections");
                self.apply_action_status(res);
            }
            "Editor: Rotate Selections Forward" => {
                let res = self.execute_palette_action("editor: rotate selections forward");
                self.apply_action_status(res);
            }
            "Editor: Rotate Selections Backward" => {
                let res = self.execute_palette_action("editor: rotate selections backward");
                self.apply_action_status(res);
            }
            "Editor: Wrap with Parentheses" => {
                let res = self.execute_palette_action("editor: wrap with parens");
                self.apply_action_status(res);
            }
            "Editor: Wrap with Brackets" => {
                let res = self.execute_palette_action("editor: wrap with brackets");
                self.apply_action_status(res);
            }
            "Editor: Wrap with Braces" => {
                let res = self.execute_palette_action("editor: wrap with braces");
                self.apply_action_status(res);
            }
            "Editor: Wrap with Backticks" => {
                let res = self.execute_palette_action("editor: wrap with backticks");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines Desc (Case Insensitive)" => {
                let res = self.execute_palette_action("editor: sort lines desc case insensitive");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines (Natural Desc)" => {
                let res = self.execute_palette_action("editor: sort lines natural desc");
                self.apply_action_status(res);
            }
            "Editor: Quote Lines (Backtick)" => {
                let res = self.execute_palette_action("editor: quote lines backtick");
                self.apply_action_status(res);
            }
            "Editor: Join Lines with Space" => {
                let res = self.execute_palette_action("editor: join lines space");
                self.apply_action_status(res);
            }
            "Editor: Decimal to Hex" => {
                let res = self.execute_palette_action("editor: dec to hex");
                self.apply_action_status(res);
            }
            "Editor: Hex to Decimal" => {
                let res = self.execute_palette_action("editor: hex to dec");
                self.apply_action_status(res);
            }
            "Editor: Decimal to Binary" => {
                let res = self.execute_palette_action("editor: dec to bin");
                self.apply_action_status(res);
            }
            "Editor: Binary to Decimal" => {
                let res = self.execute_palette_action("editor: bin to dec");
                self.apply_action_status(res);
            }
            "Editor: ASCII Fold" => {
                let res = self.execute_palette_action("editor: ascii fold");
                self.apply_action_status(res);
            }
            "Editor: CSV Escape" => {
                let res = self.execute_palette_action("editor: csv escape");
                self.apply_action_status(res);
            }
            "Editor: Shrink Selections" => {
                let res = self.execute_palette_action("editor: shrink selections");
                self.apply_action_status(res);
            }
            "Editor: Expand Selections" => {
                let res = self.execute_palette_action("editor: expand selections");
                self.apply_action_status(res);
            }
            "Editor: Keep First Cursor" => {
                let res = self.execute_palette_action("editor: keep first cursor");
                self.apply_action_status(res);
            }
            "Editor: Keep Last Cursor" => {
                let res = self.execute_palette_action("editor: keep last cursor");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines (Numeric Desc)" => {
                let res = self.execute_palette_action("editor: sort lines numeric desc");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines by Word Count" => {
                let res = self.execute_palette_action("editor: sort lines by word count");
                self.apply_action_status(res);
            }
            "Editor: Keep Unique Lines Only" => {
                let res = self.execute_palette_action("editor: keep unique only");
                self.apply_action_status(res);
            }
            "Editor: Join Lines with Tab" => {
                let res = self.execute_palette_action("editor: join lines tab");
                self.apply_action_status(res);
            }
            "Editor: CSV Unescape" => {
                let res = self.execute_palette_action("editor: csv unescape");
                self.apply_action_status(res);
            }
            "Editor: Decimal to Octal" => {
                let res = self.execute_palette_action("editor: dec to oct");
                self.apply_action_status(res);
            }
            "Editor: Octal to Decimal" => {
                let res = self.execute_palette_action("editor: oct to dec");
                self.apply_action_status(res);
            }
            "Editor: SQL Escape" => {
                let res = self.execute_palette_action("editor: sql escape");
                self.apply_action_status(res);
            }
            "Editor: SQL Unescape" => {
                let res = self.execute_palette_action("editor: sql unescape");
                self.apply_action_status(res);
            }
            "Editor: Strip Punctuation" => {
                let res = self.execute_palette_action("editor: strip punctuation");
                self.apply_action_status(res);
            }
            "Editor: Select Line Contents" => {
                let res = self.execute_palette_action("editor: select line contents");
                self.apply_action_status(res);
            }
            "Editor: Select to Line Start" => {
                let res = self.execute_palette_action("editor: select to bol");
                self.apply_action_status(res);
            }
            "Editor: Select to Line End" => {
                let res = self.execute_palette_action("editor: select to eol");
                self.apply_action_status(res);
            }
            "Editor: Duplicate Selections" => {
                let res = self.execute_palette_action("editor: duplicate selections");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines by Word Count Descending" => {
                let res =
                    self.execute_palette_action("editor: sort lines by word count descending");
                self.apply_action_status(res);
            }
            "Editor: Split Lines on Semicolon" => {
                let res = self.execute_palette_action("editor: split lines on semicolon");
                self.apply_action_status(res);
            }
            "Editor: Join Lines with Semicolon" => {
                let res = self.execute_palette_action("editor: join lines with semicolon");
                self.apply_action_status(res);
            }
            "Editor: Toggle Markdown Blockquote" => {
                let res = self.execute_palette_action("editor: toggle markdown blockquote");
                self.apply_action_status(res);
            }
            "Editor: XML Escape" => {
                let res = self.execute_palette_action("editor: xml escape");
                self.apply_action_status(res);
            }
            "Editor: XML Unescape" => {
                let res = self.execute_palette_action("editor: xml unescape");
                self.apply_action_status(res);
            }
            "Editor: Strip Digits" => {
                let res = self.execute_palette_action("editor: strip digits");
                self.apply_action_status(res);
            }
            "Editor: Keep Digits Only" => {
                let res = self.execute_palette_action("editor: keep digits only");
                self.apply_action_status(res);
            }
            "Editor: Reverse Words" => {
                let res = self.execute_palette_action("editor: reverse words");
                self.apply_action_status(res);
            }
            "Editor: Strip Markdown Formatting" => {
                let res = self.execute_palette_action("editor: strip markdown formatting");
                self.apply_action_status(res);
            }
            "Editor: Select to Beginning of File" => {
                let res = self.execute_palette_action("editor: select to beginning of file");
                self.apply_action_status(res);
            }
            "Editor: Select to End of File" => {
                let res = self.execute_palette_action("editor: select to end of file");
                self.apply_action_status(res);
            }
            "Editor: Collapse Selections to Start" => {
                let res = self.execute_palette_action("editor: collapse selections to start");
                self.apply_action_status(res);
            }
            "Editor: Collapse Selections to End" => {
                let res = self.execute_palette_action("editor: collapse selections to end");
                self.apply_action_status(res);
            }
            "Editor: Split Lines on Pipe" => {
                let res = self.execute_palette_action("editor: split lines on pipe");
                self.apply_action_status(res);
            }
            "Editor: Join Lines with Pipe" => {
                let res = self.execute_palette_action("editor: join lines with pipe");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines by Last Word" => {
                let res = self.execute_palette_action("editor: sort lines by last word");
                self.apply_action_status(res);
            }
            "Editor: Trim Leading and Trailing Blank Lines" => {
                let res =
                    self.execute_palette_action("editor: trim leading and trailing blank lines");
                self.apply_action_status(res);
            }
            "Editor: Escape C String" => {
                let res = self.execute_palette_action("editor: escape c string");
                self.apply_action_status(res);
            }
            "Editor: Unescape C String" => {
                let res = self.execute_palette_action("editor: unescape c string");
                self.apply_action_status(res);
            }
            "Editor: ROT47" => {
                let res = self.execute_palette_action("editor: rot47");
                self.apply_action_status(res);
            }
            "Editor: Strip Non-ASCII Characters" => {
                let res = self.execute_palette_action("editor: strip non-ascii characters");
                self.apply_action_status(res);
            }
            "Editor: Collapse Spaces per Line" => {
                let res = self.execute_palette_action("editor: collapse spaces per line");
                self.apply_action_status(res);
            }
            "Editor: Reverse Characters per Line" => {
                let res = self.execute_palette_action("editor: reverse characters per line");
                self.apply_action_status(res);
            }
            "Editor: Wrap Selections with Double Quotes" => {
                let res = self.execute_palette_action("editor: wrap with double quotes");
                self.apply_action_status(res);
            }
            "Editor: Wrap Selections with Single Quotes" => {
                let res = self.execute_palette_action("editor: wrap with single quotes");
                self.apply_action_status(res);
            }
            "Editor: Wrap Selections with Angle Brackets" => {
                let res = self.execute_palette_action("editor: wrap with angle brackets");
                self.apply_action_status(res);
            }
            "Editor: Drop First Cursor" => {
                let res = self.execute_palette_action("editor: drop first cursor");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines by Last Word Descending" => {
                let res = self.execute_palette_action("editor: sort lines by last word descending");
                self.apply_action_status(res);
            }
            "Editor: Split Lines on Tab" => {
                let res = self.execute_palette_action("editor: split lines on tab");
                self.apply_action_status(res);
            }
            "Editor: Toggle Markdown Numbered List" => {
                let res = self.execute_palette_action("editor: toggle markdown numbered list");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines by File Extension" => {
                let res = self.execute_palette_action("editor: sort lines by file extension");
                self.apply_action_status(res);
            }
            "Editor: Hex to Binary" => {
                let res = self.execute_palette_action("editor: hex to binary");
                self.apply_action_status(res);
            }
            "Editor: Binary to Hex" => {
                let res = self.execute_palette_action("editor: binary to hex");
                self.apply_action_status(res);
            }
            "Editor: Strip Control Characters" => {
                let res = self.execute_palette_action("editor: strip control characters");
                self.apply_action_status(res);
            }
            "Editor: Keep Letters Only" => {
                let res = self.execute_palette_action("editor: keep letters only");
                self.apply_action_status(res);
            }
            "Editor: Keep Alphanumeric Only" => {
                let res = self.execute_palette_action("editor: keep alphanumeric only");
                self.apply_action_status(res);
            }
            "Editor: Sort Words per Line" => {
                let res = self.execute_palette_action("editor: sort words per line");
                self.apply_action_status(res);
            }
            "Editor: Keep Even Cursors" => {
                let res = self.execute_palette_action("editor: keep even cursors");
                self.apply_action_status(res);
            }
            "Editor: Keep Odd Cursors" => {
                let res = self.execute_palette_action("editor: keep odd cursors");
                self.apply_action_status(res);
            }
            "Editor: Align Lines on Pipe" => {
                let res = self.execute_palette_action("editor: align lines on pipe");
                self.apply_action_status(res);
            }
            "Editor: Align Lines on Comma" => {
                let res = self.execute_palette_action("editor: align lines on comma");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines by File Extension Descending" => {
                let res =
                    self.execute_palette_action("editor: sort lines by file extension descending");
                self.apply_action_status(res);
            }
            "Editor: Split Lines on Colon" => {
                let res = self.execute_palette_action("editor: split lines on colon");
                self.apply_action_status(res);
            }
            "Editor: Join Lines with Colon" => {
                let res = self.execute_palette_action("editor: join lines with colon");
                self.apply_action_status(res);
            }
            "Editor: Double Space Lines" => {
                let res = self.execute_palette_action("editor: double space lines");
                self.apply_action_status(res);
            }
            "Editor: Octal to Hex" => {
                let res = self.execute_palette_action("editor: octal to hex");
                self.apply_action_status(res);
            }
            "Editor: Hex to Octal" => {
                let res = self.execute_palette_action("editor: hex to octal");
                self.apply_action_status(res);
            }
            "Editor: Octal to Binary" => {
                let res = self.execute_palette_action("editor: octal to binary");
                self.apply_action_status(res);
            }
            "Editor: Binary to Octal" => {
                let res = self.execute_palette_action("editor: binary to octal");
                self.apply_action_status(res);
            }
            "Editor: Unique Words per Line" => {
                let res = self.execute_palette_action("editor: unique words per line");
                self.apply_action_status(res);
            }
            "Editor: Sort Words per Line Descending" => {
                let res = self.execute_palette_action("editor: sort words per line descending");
                self.apply_action_status(res);
            }
            "Editor: Split Selections into Words" => {
                let res = self.execute_palette_action("editor: split selections into words");
                self.apply_action_status(res);
            }
            "Editor: Split Selections into Characters" => {
                let res = self.execute_palette_action("editor: split selections into characters");
                self.apply_action_status(res);
            }
            "Editor: Toggle Trailing Colon" => {
                let res = self.execute_palette_action("editor: toggle trailing colon");
                self.apply_action_status(res);
            }
            "Editor: Toggle Trailing Period" => {
                let res = self.execute_palette_action("editor: toggle trailing period");
                self.apply_action_status(res);
            }
            "Editor: Delete Unbookmarked Lines" => {
                let res = self.execute_palette_action("editor: delete unbookmarked lines");
                self.apply_action_status(res);
            }
            "Editor: Convert to snake_case" => {
                let res = self.execute_palette_action("editor: snake case");
                self.apply_action_status(res);
            }
            "Editor: Convert to camelCase" => {
                let res = self.execute_palette_action("editor: camel case");
                self.apply_action_status(res);
            }
            "Editor: Convert to PascalCase" => {
                let res = self.execute_palette_action("editor: pascal case");
                self.apply_action_status(res);
            }
            "Editor: Convert to kebab-case" => {
                let res = self.execute_palette_action("editor: kebab case");
                self.apply_action_status(res);
            }
            "Editor: Remove Empty Lines" => {
                let res = self.execute_palette_action("editor: remove empty lines");
                self.apply_action_status(res);
            }
            "Editor: Close Tabs to the Left" => {
                let res = self.execute_palette_action("editor: close tabs to left");
                self.apply_action_status(res);
            }
            "Editor: Add Cursor Above" => {
                let res = self.execute_palette_action("editor: add cursor above");
                self.apply_action_status(res);
            }
            "Editor: Add Cursor Below" => {
                let res = self.execute_palette_action("editor: add cursor below");
                self.apply_action_status(res);
            }
            "Editor: Upper Case" => {
                let res = self.execute_palette_action("editor: upper case");
                self.apply_action_status(res);
            }
            "Editor: Lower Case" => {
                let res = self.execute_palette_action("editor: lower case");
                self.apply_action_status(res);
            }
            "Editor: Title Case" => {
                let res = self.execute_palette_action("editor: title case");
                self.apply_action_status(res);
            }
            "Editor: Swap Case" => {
                let res = self.execute_palette_action("editor: swap case");
                self.apply_action_status(res);
            }
            "Editor: Transpose" => {
                let res = self.execute_palette_action("editor: transpose");
                self.apply_action_status(res);
            }
            "Editor: Sort Lines" => {
                let res = self.execute_palette_action("editor: sort lines");
                self.apply_action_status(res);
            }
            "Editor: Reverse Lines" => {
                let res = self.execute_palette_action("editor: reverse lines");
                self.apply_action_status(res);
            }
            "Editor: Unique Lines" => {
                let res = self.execute_palette_action("editor: unique lines");
                self.apply_action_status(res);
            }
            "Editor: Delete to End of Line" => {
                let res = self.execute_palette_action("editor: delete to end of line");
                self.apply_action_status(res);
            }
            "Editor: Delete to Beginning of Line" => {
                let res = self.execute_palette_action("editor: delete to beginning of line");
                self.apply_action_status(res);
            }
            "Editor: Copy" => {
                let res = self.execute_palette_action("editor: copy");
                self.apply_action_status(res);
            }
            "Editor: Cut" => {
                let res = self.execute_palette_action("editor: cut");
                self.apply_action_status(res);
            }
            "Editor: Convert Indentation to Spaces" => {
                let res = self.execute_palette_action("editor: convert indentation to spaces");
                self.apply_action_status(res);
            }
            "Editor: Convert Indentation to Tabs" => {
                let res = self.execute_palette_action("editor: convert indentation to tabs");
                self.apply_action_status(res);
            }
            "Editor: Detect Indentation" => {
                let res = self.execute_palette_action("editor: detect indentation");
                self.apply_action_status(res);
            }
            "Editor: Toggle Line Ending (LF/CRLF)" => {
                let res = self.execute_palette_action("editor: toggle line ending");
                self.apply_action_status(res);
            }
            "Editor: Trim Trailing Whitespace" => {
                let res = self.execute_palette_action("editor: trim trailing whitespace");
                self.apply_action_status(res);
            }
            "Editor: Ensure Final Newline" => {
                let res = self.execute_palette_action("editor: ensure final newline");
                self.apply_action_status(res);
            }
            "View: Toggle Word Wrap" => {
                let res = self.execute_palette_action("view: toggle word wrap");
                self.apply_action_status(res);
            }
            "View: Toggle Sidebar" => {
                let res = self.execute_palette_action("view: toggle sidebar");
                self.apply_action_status(res);
            }
            "Editor: Paste" => {
                let res = self.execute_palette_action("editor: paste");
                self.apply_action_status(res);
            }
            "Editor: Paste from History" => {
                let res = self.execute_palette_action("editor: paste from history");
                self.apply_action_status(res);
            }
            "Editor: Find and Replace" => {
                let res = self.execute_palette_action("editor: find and replace");
                self.apply_action_status(res);
            }
            "Editor: Replace Next" => {
                let res = self.execute_palette_action("editor: replace next");
                self.apply_action_status(res);
            }
            "Editor: Replace All" => {
                let res = self.execute_palette_action("editor: replace all");
                self.apply_action_status(res);
            }
            "Editor: Toggle Find Regex" => {
                let res = self.execute_palette_action("editor: toggle find regex");
                self.apply_action_status(res);
            }
            "Editor: Toggle Find Case Sensitive" => {
                let res = self.execute_palette_action("editor: toggle find case sensitive");
                self.apply_action_status(res);
            }
            "Editor: Toggle Find Whole Word" => {
                let res = self.execute_palette_action("editor: toggle find whole word");
                self.apply_action_status(res);
            }
            "Editor: Toggle Replace Preserve Case" => {
                let res = self.execute_palette_action("editor: toggle replace preserve case");
                self.apply_action_status(res);
            }
            "Editor: Goto Symbol" => {
                let res = self.execute_palette_action("editor: goto symbol");
                self.apply_action_status(res);
            }
            "Editor: Goto Line" => {
                let res = self.execute_palette_action("editor: goto line");
                self.apply_action_status(res);
            }
            "Tools: Open File" => {
                let res = self.execute_palette_action("tools: open file");
                self.apply_action_status(res);
            }
            "Tools: Review" => {
                let res = self.execute_palette_action("tools: review");
                self.apply_action_status(res);
            }
            "Tools: Terminal" => {
                let res = self.execute_palette_action("tools: terminal");
                self.apply_action_status(res);
            }
            "Tools: Browser" => {
                let res = self.execute_palette_action("tools: browser");
                self.apply_action_status(res);
            }
            "Tools: Media" => {
                let res = self.execute_palette_action("tools: media");
                self.apply_action_status(res);
            }
            "Tools: Plugins" => {
                let res = self.execute_palette_action("tools: plugins");
                self.apply_action_status(res);
            }
            "Tools: Background Tasks" => {
                let res = self.execute_palette_action("tools: background tasks");
                self.apply_action_status(res);
            }
            "Tools: Block Stack" => {
                let res = self.execute_palette_action("tools: block stack");
                self.apply_action_status(res);
            }
            "Editor: Keymap Vim" => {
                let res = self.execute_palette_action("editor: keymap vim");
                self.apply_action_status(res);
            }
            "Editor: Keymap Helix" => {
                let res = self.execute_palette_action("editor: keymap helix");
                self.apply_action_status(res);
            }
            "View: Toggle Distraction-Free Mode" => {
                let res = self.execute_palette_action("view: toggle distraction-free");
                self.apply_action_status(res);
            }
            "Editor: Toggle Bookmark" => {
                let res = self.execute_palette_action("editor: toggle bookmark");
                self.apply_action_status(res);
            }
            "Editor: Next Bookmark" => {
                let res = self.execute_palette_action("editor: next bookmark");
                self.apply_action_status(res);
            }
            "Editor: Previous Bookmark" => {
                let res = self.execute_palette_action("editor: prev bookmark");
                self.apply_action_status(res);
            }
            "Editor: Clear Bookmarks" => {
                let res = self.execute_palette_action("editor: clear bookmarks");
                self.apply_action_status(res);
            }
            "Editor: Soft Undo" => {
                let res = self.execute_palette_action("editor: soft undo");
                self.apply_action_status(res);
            }
            "Editor: Soft Redo" => {
                let res = self.execute_palette_action("editor: soft redo");
                self.apply_action_status(res);
            }
            "Editor: Toggle Macro Recording" => {
                let res = self.execute_palette_action("editor: record macro");
                self.apply_action_status(res);
            }
            "Editor: Play Last Macro" => {
                let res = self.execute_palette_action("editor: play macro");
                self.apply_action_status(res);
            }
            "Workspace: Split Pane Right" => {
                let res = self.execute_palette_action("workspace: split right");
                self.apply_action_status(res);
            }
            "Workspace: Split Pane Down" => {
                let res = self.execute_palette_action("workspace: split down");
                self.apply_action_status(res);
            }
            "Workspace: Close Pane" => {
                let res = self.execute_palette_action("workspace: close pane");
                self.apply_action_status(res);
            }
            "Workspace: Focus Next Pane" => {
                let res = self.execute_palette_action("workspace: focus next pane");
                self.apply_action_status(res);
            }
            "Workspace: Focus Previous Pane" => {
                let res = self.execute_palette_action("workspace: focus prev pane");
                self.apply_action_status(res);
            }
            "Workspace: Toggle Zoom" => {
                let res = self.execute_palette_action("workspace: toggle zoom");
                self.apply_action_status(res);
            }
            "Workspace: Grow Left Rail" => {
                self.step_resize(crate::gpui::splits::ResizeHandle::Rail, 32.0);
            }
            "Workspace: Shrink Left Rail" => {
                self.step_resize(crate::gpui::splits::ResizeHandle::Rail, -32.0);
            }
            "Workspace: Grow Right Inspector" => {
                self.step_resize(crate::gpui::splits::ResizeHandle::Inspector, 32.0);
            }
            "Workspace: Shrink Right Inspector" => {
                self.step_resize(crate::gpui::splits::ResizeHandle::Inspector, -32.0);
            }
            "Workspace: Reset All Pane Splits" => {
                self.reset_all_splits();
            }
            "Editor: Next Tab" => {
                let res = self.execute_palette_action("editor: next tab");
                self.apply_action_status(res);
            }
            "Editor: Previous Tab" => {
                let res = self.execute_palette_action("editor: prev tab");
                self.apply_action_status(res);
            }
            "Workspace: Toggle Bottom Dock" => {
                let res = self.execute_palette_action("workspace: toggle bottom dock");
                self.apply_action_status(res);
            }
            "Workspace: Toggle Outline" => {
                let res = self.execute_palette_action("workspace: toggle outline");
                self.apply_action_status(res);
            }
            "Agent: Cycle Profile (Write/Ask/Minimal)" => {
                let res = self.execute_palette_action("agent: cycle profile");
                self.apply_action_status(res);
            }
            "Edit Prediction: Accept Full" => {
                let res = self.execute_palette_action("prediction: accept full");
                self.apply_action_status(res);
            }
            "Edit Prediction: Dismiss" => {
                let res = self.execute_palette_action("prediction: dismiss");
                self.apply_action_status(res);
            }
            "Debug: Continue" => {
                let res = self.execute_palette_action("debug: continue");
                self.apply_action_status(res);
            }
            "Debug: Pause" => {
                let res = self.execute_palette_action("debug: pause");
                self.apply_action_status(res);
            }
            "Debug: Step Over" => {
                let res = self.execute_palette_action("debug: step over");
                self.apply_action_status(res);
            }
            "Debug: Step Into" => {
                let res = self.execute_palette_action("debug: step into");
                self.apply_action_status(res);
            }
            "Debug: Step Out" => {
                let res = self.execute_palette_action("debug: step out");
                self.apply_action_status(res);
            }
            "Debug: Stop" => {
                let res = self.execute_palette_action("debug: stop");
                self.apply_action_status(res);
            }
            "Debug: Toggle Breakpoint" => {
                let res = self.execute_palette_action("debug: toggle breakpoint");
                self.apply_action_status(res);
            }
            "Debug: Evaluate Expression" => {
                let res = self.execute_palette_action("debug: evaluate");
                self.apply_action_status(res);
            }
            "Debug: Refresh Stack & Variables" => {
                let res = self.execute_palette_action("debug: refresh stack");
                self.apply_action_status(res);
            }
            "Debug: Clear Console" => {
                let res = self.execute_palette_action("debug: clear console");
                self.apply_action_status(res);
            }
            "Debug: Clear Breakpoints" => {
                let res = self.execute_palette_action("debug: clear breakpoints");
                self.apply_action_status(res);
            }
            "REPL: Grant Trust" => {
                let res = self.execute_palette_action("repl: grant trust");
                self.apply_action_status(res);
            }
            "REPL: Run Active Cell" => {
                let res = self.execute_palette_action("repl: run cell");
                self.apply_action_status(res);
            }
            "REPL: Run Selection" => {
                let res = self.execute_palette_action("repl: run selection");
                self.apply_action_status(res);
            }
            "REPL: Interrupt Kernel" => {
                let res = self.execute_palette_action("repl: interrupt");
                self.apply_action_status(res);
            }
            "REPL: Restart Kernel" => {
                let res = self.execute_palette_action("repl: restart");
                self.apply_action_status(res);
            }
            "REPL: Clear Outputs" => {
                let res = self.execute_palette_action("repl: clear outputs");
                self.apply_action_status(res);
            }
            "REPL: Revoke Trust" => {
                let res = self.execute_palette_action("repl: revoke trust");
                self.apply_action_status(res);
            }
            "REPL: Next Cell" => {
                let res = self.execute_palette_action("repl: next cell");
                self.apply_action_status(res);
            }
            "REPL: Previous Cell" => {
                let res = self.execute_palette_action("repl: prev cell");
                self.apply_action_status(res);
            }
            "Tests: Discover in Active File" => {
                let res = self.execute_palette_action("tests: discover");
                self.apply_action_status(res);
            }
            "Tests: Run All" => {
                let res = self.execute_palette_action("tests: run all");
                self.apply_action_status(res);
            }
            "Tests: Run Failed" => {
                let res = self.execute_palette_action("tests: run failed");
                self.apply_action_status(res);
            }
            "Tests: Filter All" => {
                let res = self.execute_palette_action("tests: filter all");
                self.apply_action_status(res);
            }
            "Tests: Filter Failed" => {
                let res = self.execute_palette_action("tests: filter failed");
                self.apply_action_status(res);
            }
            "Tests: Filter Passed" => {
                let res = self.execute_palette_action("tests: filter passed");
                self.apply_action_status(res);
            }
            "Remote: List Sessions" => {
                let res = self.execute_palette_action("remote: list");
                self.apply_action_status(res);
            }
            "Remote: Connect Session" => {
                let res = self.execute_palette_action("remote: connect");
                self.apply_action_status(res);
            }
            "Remote: Disconnect Session" => {
                let res = self.execute_palette_action("remote: disconnect");
                self.apply_action_status(res);
            }
            "Remote: Forward Port" => {
                let res = self.execute_palette_action("remote: forward port");
                self.apply_action_status(res);
            }
            "Extensions: Manage WASI Plugins" => {
                let res = self.execute_palette_action("extensions: manage");
                self.apply_action_status(res);
            }
            "Extensions: Enable All WASI Plugins" => {
                let res = self.execute_palette_action("extensions: enable all");
                self.apply_action_status(res);
            }
            "Extensions: Disable All WASI Plugins" => {
                let res = self.execute_palette_action("extensions: disable all");
                self.apply_action_status(res);
            }
            "Extensions: Install Signed WASI" => {
                let res = self.execute_palette_action("extensions: install");
                self.apply_action_status(res);
            }
            "Extensions: Toggle First Extension" => {
                let res = self.execute_palette_action("extensions: toggle");
                self.apply_action_status(res);
            }
            "Extensions: Uninstall First Extension" => {
                let res = self.execute_palette_action("extensions: uninstall");
                self.apply_action_status(res);
            }
            "Collab: Follow / Unfollow Peer" => {
                let res = self.execute_palette_action("collab: toggle follow");
                self.apply_action_status(res);
            }
            "Collab: Toggle Call Mute" => {
                let res = self.execute_palette_action("collab: toggle mute");
                self.apply_action_status(res);
            }
            "Collab: Toggle Call Deafen" => {
                let res = self.execute_palette_action("collab: toggle deafen");
                self.apply_action_status(res);
            }
            "Collab: Join Room" => {
                let res = self.execute_palette_action("collab: join room");
                self.apply_action_status(res);
            }
            "Collab: Leave Room" => {
                let res = self.execute_palette_action("collab: leave room");
                self.apply_action_status(res);
            }
            "Collab: Sync Peer Cursors" => {
                let res = self.execute_palette_action("collab: sync cursors");
                self.apply_action_status(res);
            }
            "Collab: Copy P2P Invite" => {
                let res = self.execute_palette_action("collab: copy p2p invite");
                self.apply_action_status(res);
            }
            "Collab: Add P2P Peer" => {
                let res = self.execute_palette_action("collab: add p2p peer");
                self.apply_action_status(res);
            }
            "Collab: Create Channel" => {
                let res = self.execute_palette_action("collab: create channel");
                self.apply_action_status(res);
            }
            "Collab: Switch Channel" => {
                let res = self.execute_palette_action("collab: switch channel");
                self.apply_action_status(res);
            }
            "Collab: Toggle Screen Share" => {
                let res = self.execute_palette_action("collab: toggle screen share");
                self.apply_action_status(res);
            }
            "Collab: Set Self-Hosted Relay" => {
                let res = self.execute_palette_action("collab: set relay");
                self.apply_action_status(res);
            }
            "Replay: Inspect Tape" => {
                let res = self.execute_palette_action("replay: inspect");
                self.apply_action_status(res);
            }
            "Outbox: List Entries" => {
                let res = self.execute_palette_action("outbox: list");
                self.apply_action_status(res);
            }
            "Outbox: Discard Siblings" => {
                let res = self.execute_palette_action("outbox: discard");
                self.apply_action_status(res);
            }
            "Cache: Explain Prefix" => {
                let res = self.execute_palette_action("cache: explain");
                self.apply_action_status(res);
            }
            "Rules: List Local AST Guards" => {
                let res = self.execute_palette_action("rules: list");
                self.apply_action_status(res);
            }
            "Rules: Inspect" => {
                let res = self.execute_palette_action("rules: inspect");
                self.apply_action_status(res);
            }
            "Rules: Promote" => {
                let res = self.execute_palette_action("rules: promote");
                self.apply_action_status(res);
            }
            "Rules: Quarantine" => {
                let res = self.execute_palette_action("rules: quarantine");
                self.apply_action_status(res);
            }
            "OpenCode: Toggle Steer / Queue" => {
                self.oc_toggle_delivery_mode();
            }
            "OpenCode: Toggle Diff Unified / Split" => {
                self.oc_toggle_diff_mode();
            }
            "OpenCode: Toggle Thinking Blocks" => {
                self.oc_toggle_show_thinking();
            }
            "OpenCode: Cycle Reasoning Effort" => {
                self.oc_cycle_reasoning_effort();
            }
            "OpenCode: Cycle Agent Mode" => {
                self.oc_cycle_agent_mode();
            }
            "OpenCode: Stage / Clear Revert" => {
                let next_phase = if self.oc.revert_staged {
                    srx_proto::RevertPhaseDto::Clear
                } else {
                    srx_proto::RevertPhaseDto::Stage
                };
                self.oc_revert(next_phase);
            }
            "OpenCode: Next DX Tip" => {
                self.status_message = self.oc.next_dx_tip().to_owned();
            }
            "OpenCode: New Chat Session" => {
                self.oc_create_session();
            }
            "OpenCode: Fork Active Session" => {
                self.oc_fork_session();
            }
            "OpenCode: Compact Session (20% Buffer)" => {
                self.oc_compact();
            }
            "OpenCode: Interrupt Active Turn" => {
                self.oc_interrupt();
            }
            "OpenCode: Export Sanitized Snapshot" => {
                self.oc_export_session();
            }
            "OpenCode: Move Session to Repo" => {
                let _ = self.oc_open_move_composer();
            }
            "OpenCode: Archive Active Session" => {
                self.oc_archive_session();
            }
            "OpenCode: Generate Mobile Pair QR" => {
                self.oc_create_pair_qr();
            }
            "OpenCode: Sync srxd State" => {
                self.oc_refresh_all();
            }
            "OpenCode Settings: General" => {
                self.oc_select_settings_page(crate::opencode_desk::OpenCodeSettingsPage::General);
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "OpenCode Settings: Appearance" => {
                self.oc_select_settings_page(
                    crate::opencode_desk::OpenCodeSettingsPage::Appearance,
                );
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "OpenCode Settings: Providers" => {
                self.oc_select_settings_page(crate::opencode_desk::OpenCodeSettingsPage::Providers);
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "OpenCode Settings: Models" => {
                self.oc_select_settings_page(crate::opencode_desk::OpenCodeSettingsPage::Models);
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "OpenCode Settings: Agents" => {
                self.oc_select_settings_page(crate::opencode_desk::OpenCodeSettingsPage::Agents);
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "OpenCode Settings: Permissions" => {
                self.oc_select_settings_page(
                    crate::opencode_desk::OpenCodeSettingsPage::Permissions,
                );
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "OpenCode Settings: Timeline" => {
                self.oc_select_settings_page(crate::opencode_desk::OpenCodeSettingsPage::Timeline);
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "OpenCode Settings: Shortcuts" => {
                self.oc_select_settings_page(crate::opencode_desk::OpenCodeSettingsPage::Shortcuts);
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "OpenCode Settings: Servers" => {
                self.oc_select_settings_page(crate::opencode_desk::OpenCodeSettingsPage::Servers);
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "OpenCode Settings: Worktrees" => {
                self.oc_select_settings_page(crate::opencode_desk::OpenCodeSettingsPage::Worktrees);
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "OpenCode Settings: MCP" => {
                self.oc_select_settings_page(crate::opencode_desk::OpenCodeSettingsPage::Mcp);
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "OpenCode Settings: Notifications" => {
                self.oc_select_settings_page(
                    crate::opencode_desk::OpenCodeSettingsPage::Notifications,
                );
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "OpenCode Settings: Secrets" => {
                self.oc_select_settings_page(crate::opencode_desk::OpenCodeSettingsPage::Secrets);
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "OpenCode Settings: About" => {
                self.oc_select_settings_page(crate::opencode_desk::OpenCodeSettingsPage::About);
                self.open_settings_section(SettingsSection::OpenCode);
            }
            "Thread Hub: New Thread" => {
                let provider = self.settings_desk.model.default_thread_provider.clone();
                let res = self
                    .create_t3_thread(
                        format!("Thread {}", self.oc.threads.len() + 1),
                        provider,
                        "default".to_owned(),
                    )
                    .map(|_| ());
                self.apply_action_status(res);
            }
            "Thread Hub: Cycle Provider / Model" => {
                let res = self.cycle_active_thread_provider().map(|_| ());
                self.apply_action_status(res);
            }
            "Thread Hub: Save Turn Checkpoint" => {
                let res = self
                    .checkpoint_active_thread("manual checkpoint".to_owned())
                    .map(|_| ());
                self.apply_action_status(res);
            }
            "Thread Hub: Revert Latest Checkpoint" => {
                let res = self.revert_latest_thread_checkpoint().map(|_| ());
                self.apply_action_status(res);
            }
            "Thread Hub: Handoff to Next Provider" => {
                let next = self.next_t3_provider().to_owned();
                let res = self.handoff_active_thread(next).map(|_| ());
                self.apply_action_status(res);
            }
            "Thread Hub: Settle Active Thread" => {
                let res = self.settle_active_thread().map(|_| ());
                self.apply_action_status(res);
            }
            "Thread Hub: Unsettle Active Thread" => {
                let res = self.unsettle_active_thread().map(|_| ());
                self.apply_action_status(res);
            }
            "Thread Hub: Archive Active Thread" => {
                let res = self.archive_active_thread().map(|_| ());
                self.apply_action_status(res);
            }
            "Worktree: Commit Staged Changes" => {
                let res = self
                    .commit_selected_worktree("feat: checkpoint worktree changes".to_owned())
                    .map(|_| ());
                self.apply_action_status(res);
            }
            "Worktree: Push Branch (Policy-Gated)" => {
                let res = self.push_selected_worktree("origin".to_owned()).map(|_| ());
                self.apply_action_status(res);
            }
            "Worktree: Draft Pull Request" => {
                let res = self.draft_selected_worktree_pr().map(|_| ());
                self.apply_action_status(res);
            }
            "Pairing: Approve Pending Device" => {
                let pending_id = self
                    .shell
                    .live_state()
                    .paired_devices
                    .iter()
                    .find(|d| !d.revoked && !d.approved)
                    .map(|d| d.id.clone());
                if let Some(dev_id) = pending_id {
                    let res = self.approve_pair(dev_id).map(|_| ());
                    self.apply_action_status(res);
                } else {
                    self.open_settings_section(SettingsSection::Pairing);
                    self.status_message = "No devices awaiting approval.".to_owned();
                }
            }
            "Zed: Toggle Relative Line Numbers" => {
                let res = self.execute_palette_action("zed: toggle relative line numbers");
                self.apply_action_status(res);
            }
            "Zed: Toggle Inline Blame" => {
                let res = self.execute_palette_action("zed: toggle inline blame");
                self.apply_action_status(res);
            }
            "Zed: Toggle Layout (IDE / Thread)" | "Zed: Toggle Layout (Classic / Delta)" => {
                let res = self.execute_palette_action("zed: toggle layout style");
                self.apply_action_status(res);
            }
            "Zed: Toggle Project Panel Dock (Left / Right)" => {
                let res = self.execute_palette_action("zed: toggle project panel dock");
                self.apply_action_status(res);
            }
            "Zed: Cycle Base Keymap" => {
                let res = self.execute_palette_action("zed: cycle base keymap");
                self.apply_action_status(res);
            }
            "Zed: Cycle Theme Mode" => {
                let res = self.execute_palette_action("zed: cycle theme mode");
                self.apply_action_status(res);
            }
            "Zed: Import Workspace Config (.zed)" => {
                let res = self.execute_palette_action("zed: import workspace config");
                self.apply_action_status(res);
            }
            "Zed: Revoke Workspace Trust" => {
                let res = self.execute_palette_action("zed: revoke trust");
                self.apply_action_status(res);
            }
            "Zed: Cycle Soft Wrap" => {
                let res = self.execute_palette_action("zed: cycle soft wrap");
                self.apply_action_status(res);
            }
            "Zed: Cycle Autosave" => {
                let res = self.execute_palette_action("zed: cycle autosave");
                self.apply_action_status(res);
            }
            "Zed: Cycle Format on Save" => {
                let res = self.execute_palette_action("zed: cycle format on save");
                self.apply_action_status(res);
            }
            "Zed: Cycle Show Whitespaces" => {
                let res = self.execute_palette_action("zed: cycle show whitespaces");
                self.apply_action_status(res);
            }
            "Zed: Cycle Cursor Shape" => {
                let res = self.execute_palette_action("zed: cycle cursor shape");
                self.apply_action_status(res);
            }
            "Zed: Cycle Line Height" => {
                let res = self.execute_palette_action("zed: cycle line height");
                self.apply_action_status(res);
            }
            "Zed: Toggle Hard Tabs" => {
                let res = self.execute_palette_action("zed: toggle hard tabs");
                self.apply_action_status(res);
            }
            "Zed: Toggle Git Gutter" => {
                let res = self.execute_palette_action("zed: toggle git gutter");
                self.apply_action_status(res);
            }
            "Zed: Toggle Indent Guides" => {
                let res = self.execute_palette_action("zed: toggle indent guides");
                self.apply_action_status(res);
            }
            "Zed: Toggle Inlay Hints" => {
                let res = self.execute_palette_action("zed: toggle inlay hints");
                self.apply_action_status(res);
            }
            "Zed: Zoom In Font Size" => {
                let res = self.execute_palette_action("zed: zoom in");
                self.apply_action_status(res);
            }
            "Zed: Zoom Out Font Size" => {
                let res = self.execute_palette_action("zed: zoom out");
                self.apply_action_status(res);
            }
            "Zed: Reset Font Size" => {
                let res = self.execute_palette_action("zed: reset zoom");
                self.apply_action_status(res);
            }
            "Task: Spawn" => {
                let res = self.execute_palette_action("task: spawn");
                self.apply_action_status(res);
            }
            "Task: Rerun Last" => {
                let res = self.execute_palette_action("task: rerun");
                self.apply_action_status(res);
            }
            "Debugger: Start (F4)" => {
                let res = self.execute_palette_action("debugger: start");
                self.apply_action_status(res);
            }
            "Editor: Insert Snippet" => {
                let res = self.execute_palette_action("editor: insert snippet");
                self.apply_action_status(res);
            }
            "Editor: Inline Assistant Start" => {
                let res = self.execute_palette_action("editor: inline assistant start");
                self.apply_action_status(res);
            }
            "Editor: Inline Assistant Regenerate" => {
                let res = self.execute_palette_action("editor: inline assistant regenerate");
                self.apply_action_status(res);
            }
            "Editor: Inline Assistant Accept" => {
                let res = self.execute_palette_action("editor: inline assistant accept");
                self.apply_action_status(res);
            }
            "Editor: Inline Assistant Reject" => {
                let res = self.execute_palette_action("editor: inline assistant reject");
                self.apply_action_status(res);
            }
            "Edit Prediction: Accept Next Word" => {
                let res = self.execute_palette_action("prediction: accept next word");
                self.apply_action_status(res);
            }
            "Edit Prediction: Accept Next Line" => {
                let res = self.execute_palette_action("prediction: accept next line");
                self.apply_action_status(res);
            }
            "Edit Prediction: Toggle Mode (Subtle / Eager)" => {
                let res = self.execute_palette_action("prediction: toggle mode");
                self.apply_action_status(res);
            }
            "Agent: Check Tool Policy" => {
                let res = self.execute_palette_action("agent: check tool policy");
                self.apply_action_status(res);
            }
            "Agent: Append Transcript Note" => {
                let res = self.execute_palette_action("agent: append note");
                self.apply_action_status(res);
            }
            "Agent: Clear Transcript" => {
                let res = self.execute_palette_action("agent: clear transcript");
                self.apply_action_status(res);
            }
            "Delta: Fork Virtual Worktree" => {
                let res = self.execute_palette_action("delta: fork worktree");
                self.apply_action_status(res);
            }
            "Delta: Switch Virtual Worktree" => {
                let res = self.execute_palette_action("delta: switch worktree");
                self.apply_action_status(res);
            }
            "Delta: Rewind Virtual Worktree" => {
                let res = self.execute_palette_action("delta: rewind worktree");
                self.apply_action_status(res);
            }
            "Delta: Inspect Agent Blame" => {
                let res = self.execute_palette_action("delta: inspect blame");
                self.apply_action_status(res);
            }
            "Delta: Add Review Comment" => {
                let res = self.execute_palette_action("delta: add comment");
                self.apply_action_status(res);
            }
            "Delta: Resolve Review Comment" => {
                let res = self.execute_palette_action("delta: resolve comment");
                self.apply_action_status(res);
            }
            "Delta: Reopen Latest Comment" => {
                let res = self.execute_palette_action("delta: reopen latest comment");
                self.apply_action_status(res);
            }
            "Delta: Share Self-Hosted Thread Link" => {
                let res = self.execute_palette_action("delta: share thread link");
                self.apply_action_status(res);
            }
            "Delta: Toggle Embedded Preview" => {
                let res = self.execute_palette_action("delta: toggle preview");
                self.apply_action_status(res);
            }
            "Orca: Create CoW Worktree" => {
                let res = self.execute_palette_action("orca: new cow worktree");
                self.apply_action_status(res);
            }
            "Orca: Check Selected Run Inbox" => {
                let res = self.execute_palette_action("orca: check inbox");
                self.apply_action_status(res);
            }
            "Orca: Start Run" => {
                let res = self.execute_palette_action("orca: start run");
                self.apply_action_status(res);
            }
            "Orca: Preview Passive orca.yaml Import" => {
                let res = self.execute_palette_action("orca: preview orca.yaml");
                self.apply_action_status(res);
            }
            "Orca: Send Mailbox Message" => {
                let res = self.execute_palette_action("orca: send mailbox");
                self.apply_action_status(res);
            }
            "Orca: Create Task" => {
                let res = self.execute_palette_action("orca: create task");
                self.apply_action_status(res);
            }
            "Orca: Create Decision Gate" => {
                let res = self.execute_palette_action("orca: create gate");
                self.apply_action_status(res);
            }
            _ => {}
        }
    }

    /// Executes a Zed-style palette action identifier on the active workbench state.
    /// Applies an edit to `virtual_line` in the active [`MultiBuffer`] and syncs backing docs.
    pub fn edit_multibuffer_line(
        &mut self,
        virtual_line: u64,
        col_byte_start: u64,
        col_byte_end: u64,
        replacement: &str,
    ) -> Result<Option<(String, u64)>, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let res = self.workspace.edit_multibuffer_line(
            virtual_line,
            col_byte_start,
            col_byte_end,
            replacement,
            kiosk,
        )?;
        if let Some((ref path, line)) = res {
            self.status_message = format!("Edited {path}:{} via multibuffer.", line + 1);
            self.refresh_active_code_lenses();
        }
        Ok(res)
    }

    /// Selects and applies redo branch `branch_index` on the active document's [`UndoTree`].
    pub fn switch_undo_branch(&mut self, branch_index: usize) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let mut rel_path = None;
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let ok = doc.switch_undo_branch(branch_index, kiosk)?;
            rel_path = Some(doc.rel_path.clone());
            self.status_message = if ok {
                format!("Switched to undo branch {branch_index}.")
            } else {
                "Undo branch not available.".to_owned()
            };
            ok
        } else {
            false
        };
        if let Some(path) = rel_path {
            self.workspace.sync_active_doc_into_map();
            self.workspace.refresh_multibuffer_buffer(&path);
        }
        self.refresh_active_code_lenses();
        Ok(changed)
    }

    /// Restores the active document to any [`UndoTree`] node (`None` for the initial root).
    pub fn restore_undo_node(&mut self, target_id: Option<u64>) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let mut rel_path = None;
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let ok = doc.restore_undo_node(target_id, kiosk)?;
            rel_path = Some(doc.rel_path.clone());
            self.status_message = if ok {
                "Restored undo tree node.".to_owned()
            } else {
                "Undo tree node already active or missing.".to_owned()
            };
            ok
        } else {
            false
        };
        if let Some(path) = rel_path {
            self.workspace.sync_active_doc_into_map();
            self.workspace.refresh_multibuffer_buffer(&path);
        }
        self.refresh_active_code_lenses();
        Ok(changed)
    }

    pub fn execute_palette_action(&mut self, action_id: &str) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        match action_id {
            "editor: undo" => {
                let mut rel_path = None;
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    let changed = doc.undo(kiosk)?;
                    rel_path = Some(doc.rel_path.clone());
                    self.status_message = if changed {
                        "Undid last edit.".to_owned()
                    } else {
                        "Nothing to undo.".to_owned()
                    };
                }
                if let Some(path) = rel_path {
                    self.workspace.sync_active_doc_into_map();
                    self.workspace.refresh_multibuffer_buffer(&path);
                }
                self.refresh_active_code_lenses();
            }
            "editor: redo" => {
                let mut rel_path = None;
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    let changed = doc.redo(kiosk)?;
                    rel_path = Some(doc.rel_path.clone());
                    self.status_message = if changed {
                        "Redid edit.".to_owned()
                    } else {
                        "Nothing to redo.".to_owned()
                    };
                }
                if let Some(path) = rel_path {
                    self.workspace.sync_active_doc_into_map();
                    self.workspace.refresh_multibuffer_buffer(&path);
                }
                self.refresh_active_code_lenses();
            }
            "editor: switch undo branch" => {
                let mut rel_path = None;
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    let changed = doc.cycle_undo_branch(kiosk)?;
                    rel_path = Some(doc.rel_path.clone());
                    self.status_message = if changed {
                        "Switched undo branch.".to_owned()
                    } else {
                        "No alternate undo branch.".to_owned()
                    };
                }
                if let Some(path) = rel_path {
                    self.workspace.sync_active_doc_into_map();
                    self.workspace.refresh_multibuffer_buffer(&path);
                }
                self.refresh_active_code_lenses();
            }
            "editor: open search multibuffer" => {
                let count = self.workspace.build_multibuffer_from_search();
                self.status_message = format!("Opened search multibuffer ({count} excerpts).");
            }
            "editor: open diagnostics multibuffer" => {
                let diags = self.shell.ide().lsp_overlay.diagnostics.clone();
                let count = self.workspace.build_multibuffer_from_diagnostics(&diags);
                self.status_message = format!("Opened diagnostics multibuffer ({count} excerpts).");
            }
            "editor: toggle fold" => {
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    let _ = doc.toggle_fold_at_cursor();
                    self.status_message = "Toggled code fold.".to_owned();
                }
            }
            "editor: fold all" => {
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.fold_all();
                    self.status_message = "Folded all blocks.".to_owned();
                }
            }
            "editor: unfold all" => {
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.unfold_all();
                    self.status_message = "Unfolded all blocks.".to_owned();
                }
            }
            "editor: keymap standard" => {
                self.keymap_preset = srx_kit::KeymapPreset::Cua;
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.set_keymap_mode(KeymapMode::Cua);
                }
                self.status_message = "Keymap set to Standard (CUA).".to_owned();
            }
            "editor: keymap sublime" => {
                self.set_keymap_preset(srx_kit::KeymapPreset::Sublime);
            }
            "editor: sublime snippets" => {
                if self.imported_sublime_snippets.is_empty() {
                    self.status_message = "No imported Sublime snippets.".to_owned();
                } else {
                    let triggers = self
                        .imported_sublime_snippets
                        .iter()
                        .map(|s| s.tab_trigger.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    let count = self.imported_sublime_snippets.len();
                    self.status_message =
                        format!("Imported Sublime snippets ({count}): {triggers}");
                }
            }
            "editor: sublime color scheme" => {
                if let Some(scheme) = &self.imported_sublime_color_scheme {
                    let wcag = match scheme.wcag_aa_globals_ok {
                        Some(true) => "pass",
                        Some(false) => "fail",
                        None => "n/a",
                    };
                    let fg = scheme
                        .globals
                        .get("foreground")
                        .map(String::as_str)
                        .unwrap_or("n/a");
                    let bg = scheme
                        .globals
                        .get("background")
                        .map(String::as_str)
                        .unwrap_or("n/a");
                    self.status_message = format!(
                        "Sublime color scheme '{}': WCAG AA {wcag} (fg={fg}, bg={bg}).",
                        scheme.name
                    );
                } else {
                    self.status_message = "No imported Sublime color scheme.".to_owned();
                }
            }
            "editor: clear sublime color scheme" => {
                if self.shell.is_kiosk_tv() {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                self.imported_sublime_color_scheme = None;
                self.status_message = "Cleared imported Sublime color scheme.".to_owned();
            }
            "editor: reload sublime bundle" => {
                let path = self.workspace.root.as_deref().map_or_else(
                    || std::path::PathBuf::from(".srx").join("sublime.toml"),
                    |r| r.join(".srx").join("sublime.toml"),
                );
                let _ = self.reload_sublime_bundle_from_path(&path)?;
            }
            "editor: add next match" => {
                let _ = self.dispatch_sublime_command_id("editor.add_next_match")?;
            }
            "editor: skip next match" => {
                let _ = self.dispatch_sublime_command_id("editor.skip_next_match")?;
            }
            "editor: select all matches" => {
                let _ = self.dispatch_sublime_command_id("editor.select_all_matches")?;
            }
            "editor: split selection into lines" => {
                let _ = self.dispatch_sublime_command_id("editor.split_selection_into_lines")?;
            }
            "editor: reindent" => {
                let _ = self.dispatch_sublime_command_id("editor.reindent")?;
            }
            "editor: wrap paragraph" => {
                let _ = self.dispatch_sublime_command_id("editor.wrap_paragraph")?;
            }
            "editor: permute lines" => {
                let _ = self.dispatch_sublime_command_id("editor.permute_lines")?;
            }
            "editor: toggle line comment" => {
                self.toggle_line_comment()?;
            }
            "editor: duplicate line" => {
                self.duplicate_line_or_selection()?;
            }
            "editor: delete line" => {
                self.delete_line()?;
            }
            "editor: swap line up" => {
                self.swap_lines(true)?;
            }
            "editor: swap line down" => {
                self.swap_lines(false)?;
            }
            "editor: insert line after" => {
                self.insert_line(false)?;
            }
            "editor: insert line before" => {
                self.insert_line(true)?;
            }
            "editor: indent lines" => {
                self.indent_lines(true)?;
            }
            "editor: outdent lines" => {
                self.indent_lines(false)?;
            }
            "editor: join lines" => {
                self.join_lines()?;
            }
            "editor: find next match" => {
                let _ = self.find_next_in_active_doc()?;
            }
            "editor: find previous match" => {
                let _ = self.find_prev_in_active_doc()?;
            }
            "editor: expand selection to line" => {
                let _ = self.expand_selection_to_line()?;
            }
            "editor: expand selection to brackets" => {
                let _ = self.jump_to_matching_bracket(true)?;
            }
            "editor: jump to matching bracket" => {
                let _ = self.jump_to_matching_bracket(false)?;
            }
            "editor: add cursor above" => {
                let _ = self.add_cursor_vertical(true)?;
            }
            "editor: add cursor below" => {
                let _ = self.add_cursor_vertical(false)?;
            }
            "editor: upper case" => {
                self.transform_case(srx_editor::CaseTransform::Upper)?;
            }
            "editor: lower case" => {
                self.transform_case(srx_editor::CaseTransform::Lower)?;
            }
            "editor: title case" => {
                self.transform_case(srx_editor::CaseTransform::Title)?;
            }
            "editor: swap case" => {
                self.transform_case(srx_editor::CaseTransform::Swap)?;
            }
            "editor: transpose" => {
                self.transpose_at_cursors()?;
            }
            "editor: sort lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortAsc)?;
            }
            "editor: reverse lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::Reverse)?;
            }
            "editor: unique lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::Unique)?;
            }
            "editor: delete to end of line" => {
                self.delete_to_line_boundary(true)?;
            }
            "editor: delete to beginning of line" => {
                self.delete_to_line_boundary(false)?;
            }
            "editor: copy" => {
                let _ = self.copy_editor_selection();
            }
            "editor: cut" => {
                let _ = self.cut_editor_selection()?;
            }
            "editor: paste" => {
                self.paste_editor_clipboard(None)?;
            }
            "editor: paste from history" => {
                self.paste_from_clipboard_history()?;
            }
            "editor: find and replace" => {
                self.open_editor_replace();
            }
            "editor: replace next" => {
                let _ = self.replace_next_in_active_doc()?;
            }
            "editor: replace all" => {
                let _ = self.replace_all_in_active_doc()?;
            }
            "search: project" => {
                self.sidebar_collapsed = false;
                self.active_input = crate::gpui_app::InputTarget::WorkspaceSearch;
                if !self.workspace.workspace_search_query.is_empty() {
                    let _ = self.run_workspace_search()?;
                } else {
                    self.status_message =
                        "Project search focused (type query and press Enter).".to_owned();
                }
            }
            "search: clear" => {
                self.workspace.workspace_search_query.clear();
                self.workspace.workspace_search_matches.clear();
                self.status_message = "Cleared project search.".to_owned();
            }
            "search: replace all in project" => {
                let _ = self.replace_all_in_project_workspace()?;
            }
            "editor: convert indentation to spaces" => {
                let _ = self.convert_active_indentation(true)?;
            }
            "editor: convert indentation to tabs" => {
                let _ = self.convert_active_indentation(false)?;
            }
            "editor: detect indentation" => {
                let _ = self.detect_active_indentation()?;
            }
            "editor: toggle line ending" => {
                let _ = self.toggle_active_line_ending()?;
            }
            "editor: trim trailing whitespace" => {
                let _ = self.trim_active_trailing_whitespace()?;
            }
            "editor: ensure final newline" => {
                let _ = self.ensure_active_final_newline()?;
            }
            "editor: toggle find regex" => {
                self.editor_find_regex = !self.editor_find_regex;
                let q = self.editor_find_buf.clone();
                let _ = self.search_active_document(&q);
            }
            "editor: toggle find case sensitive" => {
                self.editor_find_case_sensitive = !self.editor_find_case_sensitive;
                let q = self.editor_find_buf.clone();
                let _ = self.search_active_document(&q);
            }
            "editor: toggle find whole word" => {
                self.editor_find_whole_word = !self.editor_find_whole_word;
                let q = self.editor_find_buf.clone();
                let _ = self.search_active_document(&q);
            }
            "editor: toggle replace preserve case" => {
                self.editor_replace_preserve_case = !self.editor_replace_preserve_case;
                self.status_message = if self.editor_replace_preserve_case {
                    "Preserve case enabled.".to_owned()
                } else {
                    "Preserve case disabled.".to_owned()
                };
            }
            "editor: goto symbol" => {
                self.open_goto_symbol();
            }
            "editor: goto line" => {
                self.open_goto_line();
            }
            "tools: open file" => {
                self.open_tool(srx_kit::ToolId::OpenFile)?;
            }
            "tools: review" => {
                self.open_tool(srx_kit::ToolId::Review)?;
            }
            "tools: terminal" => {
                self.open_tool(srx_kit::ToolId::Terminal)?;
            }
            "tools: browser" => {
                self.open_tool(srx_kit::ToolId::Browser)?;
            }
            "tools: media" => {
                self.open_tool(srx_kit::ToolId::Media)?;
            }
            "tools: plugins" => {
                self.open_tool(srx_kit::ToolId::Plugins)?;
            }
            "tools: background tasks" => {
                self.open_tool(srx_kit::ToolId::BackgroundTasks)?;
            }
            "tools: block stack" => {
                self.open_tool(srx_kit::ToolId::BlockStack)?;
            }
            "view: toggle distraction-free" => {
                let _ = self.toggle_distraction_free()?;
            }
            "editor: toggle bookmark" => {
                let _ = self.toggle_bookmark()?;
            }
            "editor: next bookmark" => {
                let _ = self.next_bookmark()?;
            }
            "editor: prev bookmark" => {
                let _ = self.prev_bookmark()?;
            }
            "editor: clear bookmarks" => {
                self.clear_bookmarks()?;
            }
            "editor: soft undo" => {
                let _ = self.soft_undo()?;
            }
            "editor: soft redo" => {
                let _ = self.soft_redo()?;
            }
            "editor: record macro" => {
                let _ = self.toggle_macro_recording()?;
            }
            "editor: play macro" => {
                let _ = self.play_last_macro()?;
            }
            "editor: keymap vim" => {
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.set_keymap_mode(KeymapMode::Vim);
                }
                self.status_message = "Keymap set to Vim.".to_owned();
            }
            "editor: keymap helix" => {
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.set_keymap_mode(KeymapMode::Helix);
                }
                self.status_message = "Keymap set to Helix.".to_owned();
            }
            "workspace: split right" => {
                let _ = self.split_editor_pane(srx_kit::PaneSplitAxis::Horizontal)?;
            }
            "workspace: split down" => {
                let _ = self.split_editor_pane(srx_kit::PaneSplitAxis::Vertical)?;
            }
            "workspace: close pane" => {
                let id = self.workspace.splits.focused_pane_id;
                let _ = self.close_split_pane(id)?;
            }
            "workspace: focus next pane" => {
                let _ = self.focus_split_pane_delta(true)?;
            }
            "workspace: focus prev pane" => {
                let _ = self.focus_split_pane_delta(false)?;
            }
            "workspace: toggle zoom" => {
                let zoomed = self.workspace.splits.toggle_zoom().is_some();
                self.mark_region_dirty(PartRegion::MainStage);
                self.status_message = if zoomed {
                    "Zoomed focused pane.".to_owned()
                } else {
                    "Restored pane layout.".to_owned()
                };
            }
            "editor: next tab" => {
                let next_rel = self.workspace.splits.focused_pane_mut().and_then(|p| {
                    p.next_tab();
                    p.active().map(|t| t.rel_path.clone())
                });
                if let Some(rel) = next_rel {
                    let _ = self.open_workspace_file(&rel);
                } else if !self.open_tabs.is_empty() {
                    let cur = self
                        .workspace
                        .active_doc
                        .as_ref()
                        .and_then(|d| self.open_tabs.iter().position(|t| t == &d.rel_path))
                        .unwrap_or(0);
                    let next = self.open_tabs[(cur + 1) % self.open_tabs.len()].clone();
                    let _ = self.open_workspace_file(&next);
                }
            }
            "editor: prev tab" => {
                let prev_rel = self.workspace.splits.focused_pane_mut().and_then(|p| {
                    p.prev_tab();
                    p.active().map(|t| t.rel_path.clone())
                });
                if let Some(rel) = prev_rel {
                    let _ = self.open_workspace_file(&rel);
                } else if !self.open_tabs.is_empty() {
                    let cur = self
                        .workspace
                        .active_doc
                        .as_ref()
                        .and_then(|d| self.open_tabs.iter().position(|t| t == &d.rel_path))
                        .unwrap_or(0);
                    let prev = self.open_tabs
                        [(cur + self.open_tabs.len() - 1) % self.open_tabs.len()]
                    .clone();
                    let _ = self.open_workspace_file(&prev);
                }
            }
            "editor: fold current" => {
                let _ = self.fold_current()?;
            }
            "editor: unfold current" => {
                let _ = self.unfold_current()?;
            }
            "editor: fold level 1" => {
                let _ = self.fold_level(1)?;
            }
            "editor: fold level 2" => {
                let _ = self.fold_level(2)?;
            }
            "editor: fold level 3" => {
                let _ = self.fold_level(3)?;
            }
            "editor: fold level 4" => {
                let _ = self.fold_level(4)?;
            }
            "editor: close tab" => {
                if let Some(rel) = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| d.rel_path.clone())
                {
                    self.close_editor_tab(&rel);
                }
            }
            "editor: close other tabs" => {
                let _ = self.close_other_tabs();
            }
            "editor: reopen closed tab" => {
                let _ = self.reopen_closed_tab()?;
            }
            "editor: move tab left" => {
                let _ = self.move_active_tab(-1);
            }
            "editor: move tab right" => {
                let _ = self.move_active_tab(1);
            }
            "navigate: jump back" => {
                let _ = self.jump_back()?;
            }
            "navigate: jump forward" => {
                let _ = self.jump_forward()?;
            }
            "navigate: switch header source" => {
                let _ = self.switch_header_source()?;
            }
            "editor: subword left" => {
                let _ = self.move_cursor_subword(false, false)?;
            }
            "editor: subword right" => {
                let _ = self.move_cursor_subword(true, false)?;
            }
            "find: replace in files" => {
                self.active_stage_overlay = None;
                self.active_input = crate::gpui_app::InputTarget::WorkspaceSearch;
                self.status_message =
                    "Replace in files active. Enter query and replacement.".to_owned();
            }
            "editor: toggle block comment" => {
                let _ = self.toggle_block_comment()?;
            }
            "editor: expand selection to indentation" => {
                let _ = self.expand_selection_to_indentation()?;
            }
            "editor: expand selection to quotes" => {
                let _ = self.expand_selection_to_quotes()?;
            }
            "file: save all" => {
                let _ = self.save_all_documents()?;
            }
            "file: revert" => {
                self.revert_active_document()?;
            }
            "editor: close all tabs" => {
                let _ = self.close_all_tabs();
            }
            "file: copy path" => {
                let _ = self.copy_active_file_path(false)?;
            }
            "file: copy relative path" => {
                let _ = self.copy_active_file_path(true)?;
            }
            "workspace: new file" => {
                let _ = self.new_untitled_editor_tab()?;
            }
            "view: center cursor" => {
                let _ = self.center_view_on_cursor();
            }
            "view: scroll line up" => {
                let _ = self.scroll_editor_lines(-1);
            }
            "view: scroll line down" => {
                let _ = self.scroll_editor_lines(1);
            }
            "editor: delete word left" => {
                let _ = self.delete_word(false, false)?;
            }
            "editor: delete word right" => {
                let _ = self.delete_word(true, false)?;
            }
            "editor: delete subword left" => {
                let _ = self.delete_word(false, true)?;
            }
            "editor: delete subword right" => {
                let _ = self.delete_word(true, true)?;
            }
            "editor: use selection for find" => {
                let _ = self.use_selection_for_find()?;
            }
            "editor: invert selection" => {
                let _ = self.invert_selection()?;
            }
            "editor: expand selection to paragraph" => {
                let _ = self.expand_selection_to_paragraph()?;
            }
            "editor: insert line numbers" => {
                let _ = self.insert_sequence(1, 1)?;
            }
            "editor: sort lines case insensitive" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortAscIgnoreCase)?;
            }
            "editor: sort lines descending" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortDesc)?;
            }
            "editor: close tabs to right" => {
                let _ = self.close_tabs_to_right();
            }
            "editor: close unmodified tabs" => {
                let _ = self.close_unmodified_tabs();
            }
            "editor: set mark" => {
                let _ = self.set_mark();
            }
            "editor: select to mark" => {
                let _ = self.select_to_mark();
            }
            "editor: delete to mark" => {
                let _ = self.delete_to_mark()?;
            }
            "editor: swap with mark" => {
                let _ = self.swap_with_mark();
            }
            "editor: clear mark" => {
                let _ = self.clear_mark();
            }
            "editor: paste and indent" => {
                self.paste_and_indent_editor_clipboard(None)?;
            }
            "editor: close tag" => {
                let _ = self.close_tag()?;
            }
            "editor: expand selection to tag" => {
                let _ = self.expand_selection_to_tag()?;
            }
            "editor: wrap with tag" => {
                self.wrap_with_tag("p")?;
            }
            "editor: flip selection" => {
                let _ = self.flip_selections();
            }
            "editor: align cursors" => {
                let _ = self.align_cursors()?;
            }
            "editor: sort lines natural" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortNatural)?;
            }
            "editor: collapse blank lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::CollapseBlank)?;
            }
            "editor: increment number" => {
                let _ = self.increment_number(1)?;
            }
            "editor: decrement number" => {
                let _ = self.increment_number(-1)?;
            }
            "view: ruler 80" => {
                self.set_ruler_column(Some(80));
            }
            "view: ruler 100" => {
                self.set_ruler_column(Some(100));
            }
            "view: ruler 120" => {
                self.set_ruler_column(Some(120));
            }
            "view: ruler off" => {
                self.set_ruler_column(None);
            }
            "editor: evaluate arithmetic" => {
                let _ = self.evaluate_arithmetic(None)?;
            }
            "editor: unwrap paragraph" => {
                let _ = self.dispatch_sublime_command_id("editor.unwrap_paragraph")?;
            }
            "editor: sort lines by length" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortLength)?;
            }
            "editor: trim leading whitespace" => {
                let _ = self.trim_leading_whitespace()?;
            }
            "editor: pop last cursor" => {
                let _ = self.pop_last_cursor();
            }
            "file: copy filename" => {
                let _ = self.copy_active_file_name()?;
            }
            "editor: shuffle lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::Shuffle)?;
            }
            "editor: expand selection to word" => {
                let _ = self.expand_selection_to_word()?;
            }
            "editor: encode base64" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Base64Encode)?;
            }
            "editor: decode base64" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Base64Decode)?;
            }
            "editor: url encode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UrlEncode)?;
            }
            "editor: url decode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UrlDecode)?;
            }
            "editor: html encode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HtmlEncode)?;
            }
            "editor: html decode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HtmlDecode)?;
            }
            "editor: select all" => {
                let _ = self.select_all_in_active_doc();
            }
            "editor: single selection" => {
                let _ = self.collapse_cursors_to_primary();
            }
            "editor: screaming snake case" => {
                self.transform_case(srx_editor::CaseTransform::ScreamingSnake)?;
            }
            "editor: dot case" => {
                self.transform_case(srx_editor::CaseTransform::Dot)?;
            }
            "editor: json escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonEscape)?;
            }
            "editor: json unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonUnescape)?;
            }
            "editor: word count" => {
                let _ = self.word_count_active_doc()?;
            }
            "editor: rot13" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Rot13)?;
            }
            "editor: hex encode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexEncode)?;
            }
            "editor: hex decode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexDecode)?;
            }
            "editor: reverse chars" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::ReverseChars)?;
            }
            "editor: unique lines case insensitive" => {
                self.sort_lines(srx_editor::LinePermuteOp::UniqueIgnoreCase)?;
            }
            "editor: keep duplicate lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::KeepDuplicates)?;
            }
            "editor: cycle quotes" => {
                let _ = self.cycle_quotes()?;
            }
            "editor: collapse whitespace" => {
                let _ = self.collapse_whitespace()?;
            }
            "editor: delete bookmarked lines" => {
                let _ = self.delete_bookmarked_lines()?;
            }
            "editor: invert bookmarks" => {
                let _ = self.invert_bookmarks()?;
            }
            "editor: convert to path case" => {
                self.transform_case(srx_editor::CaseTransform::Path)?;
            }
            "editor: convert to sentence case" => {
                self.transform_case(srx_editor::CaseTransform::Sentence)?;
            }
            "editor: convert to train case" => {
                self.transform_case(srx_editor::CaseTransform::Train)?;
            }
            "editor: sort lines by length descending" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortLengthDesc)?;
            }
            "editor: sort lines numeric" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortNumeric)?;
            }
            "editor: unique adjacent lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::UniqueAdjacent)?;
            }
            "editor: json pretty" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonPretty)?;
            }
            "editor: json minify" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonMinify)?;
            }
            "editor: json sort keys" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonSortKeys)?;
            }
            "editor: unicode escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UnicodeEscape)?;
            }
            "editor: unicode unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UnicodeUnescape)?;
            }
            "editor: strip ansi" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripAnsi)?;
            }
            "editor: trim lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::TrimLines)?;
            }
            "editor: number lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::NumberLines)?;
            }
            "editor: strip line numbers" => {
                self.sort_lines(srx_editor::LinePermuteOp::StripLineNumbers)?;
            }
            "editor: toggle trailing comma" => {
                let _ = self.toggle_line_suffix(',')?;
            }
            "editor: toggle trailing semicolon" => {
                let _ = self.toggle_line_suffix(';')?;
            }
            "editor: align on equals" => {
                let _ = self.align_on_delimiter('=')?;
            }
            "editor: align on colon" => {
                let _ = self.align_on_delimiter(':')?;
            }
            "editor: copy bookmarked lines" => {
                let _ = self.copy_bookmarked_lines()?;
            }
            "editor: quote lines double" => {
                self.sort_lines(srx_editor::LinePermuteOp::QuoteLinesDouble)?;
            }
            "editor: quote lines single" => {
                self.sort_lines(srx_editor::LinePermuteOp::QuoteLinesSingle)?;
            }
            "editor: join lines comma" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesComma)?;
            }
            "editor: split lines on comma" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnComma)?;
            }
            "editor: blake3 hash" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Blake3Hex)?;
            }
            "editor: slugify" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Slugify)?;
            }
            "editor: regex escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::RegexEscape)?;
            }
            "editor: encode base64url" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Base64UrlEncode)?;
            }
            "editor: decode base64url" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Base64UrlDecode)?;
            }
            "editor: unique selections" => {
                let _ = self.unique_selections()?;
            }
            "editor: cycle brackets" => {
                let _ = self.cycle_brackets()?;
            }
            "editor: trim selections" => {
                let _ = self.trim_selections()?;
            }
            "editor: cut bookmarked lines" => {
                let _ = self.cut_bookmarked_lines()?;
            }
            "editor: unquote lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::UnquoteLines)?;
            }
            "editor: split lines on whitespace" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnWhitespace)?;
            }
            "editor: toggle bullet list" => {
                self.sort_lines(srx_editor::LinePermuteOp::ToggleBulletList)?;
            }
            "editor: toggle todo checkbox" => {
                self.sort_lines(srx_editor::LinePermuteOp::ToggleTodoCheckbox)?;
            }
            "editor: shell quote" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::ShellQuote)?;
            }
            "editor: strip html tags" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripHtmlTags)?;
            }
            "editor: normalize whitespace" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::NormalizeWhitespace)?;
            }
            "editor: query string to json" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::QueryStringToJson)?;
            }
            "editor: json to query string" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonToQueryString)?;
            }
            "editor: drop empty selections" => {
                let _ = self.drop_empty_selections();
            }
            "editor: rotate selections forward" => {
                let _ = self.rotate_selections(true)?;
            }
            "editor: rotate selections backward" => {
                let _ = self.rotate_selections(false)?;
            }
            "editor: wrap with parens" => {
                let _ = self.wrap_selections('(', ')')?;
            }
            "editor: wrap with brackets" => {
                let _ = self.wrap_selections('[', ']')?;
            }
            "editor: wrap with braces" => {
                let _ = self.wrap_selections('{', '}')?;
            }
            "editor: wrap with backticks" => {
                let _ = self.wrap_selections('`', '`')?;
            }
            "editor: sort lines desc case insensitive" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortDescIgnoreCase)?;
            }
            "editor: sort lines natural desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortNaturalDesc)?;
            }
            "editor: quote lines backtick" => {
                self.sort_lines(srx_editor::LinePermuteOp::QuoteLinesBacktick)?;
            }
            "editor: join lines space" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesSpace)?;
            }
            "editor: dec to hex" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::DecToHex)?;
            }
            "editor: hex to dec" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexToDec)?;
            }
            "editor: dec to bin" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::DecToBin)?;
            }
            "editor: bin to dec" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::BinToDec)?;
            }
            "editor: ascii fold" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::AsciiFold)?;
            }
            "editor: csv escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CsvEscape)?;
            }
            "editor: shrink selections" => {
                let _ = self.shrink_selections();
            }
            "editor: expand selections" => {
                let _ = self.expand_selections();
            }
            "editor: keep first cursor" => {
                let _ = self.keep_first_cursor();
            }
            "editor: keep last cursor" => {
                let _ = self.keep_last_cursor();
            }
            "editor: sort lines numeric desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortNumericDesc)?;
            }
            "editor: sort lines by word count" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByWordCount)?;
            }
            "editor: keep unique only" => {
                self.sort_lines(srx_editor::LinePermuteOp::KeepUniqueOnly)?;
            }
            "editor: join lines tab" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesTab)?;
            }
            "editor: csv unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CsvUnescape)?;
            }
            "editor: dec to oct" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::DecToOct)?;
            }
            "editor: oct to dec" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::OctToDec)?;
            }
            "editor: sql escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::SqlEscape)?;
            }
            "editor: sql unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::SqlUnescape)?;
            }
            "editor: strip punctuation" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripPunctuation)?;
            }
            "editor: select line contents" => {
                let _ = self.select_line_contents()?;
            }
            "editor: select to bol" => {
                let _ = self.select_to_line_boundary(false)?;
            }
            "editor: select to eol" => {
                let _ = self.select_to_line_boundary(true)?;
            }
            "editor: duplicate selections" => {
                let _ = self.duplicate_selections()?;
            }
            "editor: sort lines by word count descending" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByWordCountDesc)?;
            }
            "editor: split lines on semicolon" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnSemicolon)?;
            }
            "editor: join lines with semicolon" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesSemicolon)?;
            }
            "editor: toggle markdown blockquote" => {
                self.sort_lines(srx_editor::LinePermuteOp::ToggleBlockquote)?;
            }
            "editor: xml escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::XmlEscape)?;
            }
            "editor: xml unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::XmlUnescape)?;
            }
            "editor: strip digits" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripDigits)?;
            }
            "editor: keep digits only" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::KeepDigitsOnly)?;
            }
            "editor: reverse words" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::ReverseWords)?;
            }
            "editor: strip markdown formatting" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripMarkdown)?;
            }
            "editor: select to beginning of file" => {
                let _ = self.select_to_doc_boundary(false)?;
            }
            "editor: select to end of file" => {
                let _ = self.select_to_doc_boundary(true)?;
            }
            "editor: collapse selections to start" => {
                let _ = self.collapse_selections_to_edge(false)?;
            }
            "editor: collapse selections to end" => {
                let _ = self.collapse_selections_to_edge(true)?;
            }
            "editor: split lines on pipe" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnPipe)?;
            }
            "editor: join lines with pipe" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesPipe)?;
            }
            "editor: sort lines by last word" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByLastWord)?;
            }
            "editor: trim leading and trailing blank lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::TrimEmptyEdgeLines)?;
            }
            "editor: escape c string" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CStringEscape)?;
            }
            "editor: unescape c string" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CStringUnescape)?;
            }
            "editor: rot47" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Rot47)?;
            }
            "editor: strip non-ascii characters" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripNonAscii)?;
            }
            "editor: collapse spaces per line" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CollapseSpaces)?;
            }
            "editor: reverse characters per line" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::ReverseCharsPerLine)?;
            }
            "editor: wrap with double quotes" => {
                let _ = self.wrap_selections('"', '"')?;
            }
            "editor: wrap with single quotes" => {
                let _ = self.wrap_selections('\'', '\'')?;
            }
            "editor: wrap with angle brackets" => {
                let _ = self.wrap_selections('<', '>')?;
            }
            "editor: drop first cursor" => {
                let _ = self.drop_first_cursor()?;
            }
            "editor: sort lines by last word descending" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByLastWordDesc)?;
            }
            "editor: split lines on tab" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnTab)?;
            }
            "editor: toggle markdown numbered list" => {
                self.sort_lines(srx_editor::LinePermuteOp::ToggleNumberedList)?;
            }
            "editor: sort lines by file extension" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByExtension)?;
            }
            "editor: hex to binary" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexToBin)?;
            }
            "editor: binary to hex" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::BinToHex)?;
            }
            "editor: strip control characters" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripControlChars)?;
            }
            "editor: keep letters only" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::KeepLettersOnly)?;
            }
            "editor: keep alphanumeric only" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::KeepAlphanumeric)?;
            }
            "editor: sort words per line" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::SortWordsPerLine)?;
            }
            "editor: keep even cursors" => {
                let _ = self.keep_alternating_cursors(false)?;
            }
            "editor: keep odd cursors" => {
                let _ = self.keep_alternating_cursors(true)?;
            }
            "editor: align lines on pipe" => {
                let _ = self.align_on_delimiter('|')?;
            }
            "editor: align lines on comma" => {
                let _ = self.align_on_delimiter(',')?;
            }
            "editor: sort lines by file extension descending" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByExtensionDesc)?;
            }
            "editor: split lines on colon" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnColon)?;
            }
            "editor: join lines with colon" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesColon)?;
            }
            "editor: double space lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::DoubleSpaceLines)?;
            }
            "editor: octal to hex" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::OctToHex)?;
            }
            "editor: hex to octal" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexToOct)?;
            }
            "editor: octal to binary" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::OctToBin)?;
            }
            "editor: binary to octal" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::BinToOct)?;
            }
            "editor: unique words per line" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UniqueWordsPerLine)?;
            }
            "editor: sort words per line descending" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::SortWordsPerLineDesc)?;
            }
            "editor: split selections into words" => {
                let _ = self.split_selections_into_words()?;
            }
            "editor: split selections into characters" => {
                let _ = self.split_selections_into_chars()?;
            }
            "editor: toggle trailing colon" => {
                let _ = self.toggle_line_suffix(':')?;
            }
            "editor: toggle trailing period" => {
                let _ = self.toggle_line_suffix('.')?;
            }
            "editor: unwrap delimiters" => {
                let _ = self.unwrap_delimiters()?;
            }
            "editor: toggle word" => {
                let _ = self.toggle_word()?;
            }
            "editor: sort selections" => {
                let _ = self.sort_selections(false)?;
            }
            "editor: reverse selections" => {
                let _ = self.sort_selections(true)?;
            }
            "editor: delete unbookmarked lines" => {
                let _ = self.delete_unbookmarked_lines()?;
            }
            "editor: snake case" => {
                self.transform_case(srx_editor::CaseTransform::Snake)?;
            }
            "editor: camel case" => {
                self.transform_case(srx_editor::CaseTransform::Camel)?;
            }
            "editor: pascal case" => {
                self.transform_case(srx_editor::CaseTransform::Pascal)?;
            }
            "editor: kebab case" => {
                self.transform_case(srx_editor::CaseTransform::Kebab)?;
            }
            "editor: remove empty lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::RemoveEmpty)?;
            }
            "editor: close tabs to left" => {
                let _ = self.close_tabs_to_left();
            }
            "editor: use selection for replace" => {
                let _ = self.use_selection_for_replace()?;
            }
            "editor: quick find" => {
                let _ = self.quick_find_under_cursor()?;
            }
            "editor: select all bookmarks" => {
                let _ = self.select_all_bookmarks()?;
            }
            "workspace: toggle bottom dock" => {
                self.workspace.splits.toggle_dock(
                    srx_kit::DockSide::Bottom,
                    Some(srx_kit::DockPanelKind::Diagnostics),
                );
                self.status_message = "Toggled bottom dock.".to_owned();
            }
            "workspace: toggle outline" => {
                self.workspace.splits.toggle_dock(
                    srx_kit::DockSide::Right,
                    Some(srx_kit::DockPanelKind::Outline),
                );
                self.status_message = "Toggled outline dock.".to_owned();
            }
            "agent: cycle profile" => {
                let next = self.oc.cycle_agent_profile(kiosk)?;
                self.zed_agent.profile = next;
                self.status_message = format!("Agent Panel profile: {}.", next.label());
            }
            "prediction: toggle mode" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                self.zed_prediction.mode = self.zed_prediction.mode.toggle();
                self.status_message = format!(
                    "Edit Prediction mode: {}.",
                    self.zed_prediction.mode.label()
                );
            }
            "agent: check tool policy" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let raw = self.editor_line_buf.trim();
                let tool = if raw.is_empty() { "edit_file" } else { raw };
                let verdict = self.authorize_zed_agent_tool(tool, true)?;
                self.status_message = match verdict {
                    srx_policy::PolicyVerdict::Permit => {
                        format!("Agent policy permitted tool '{tool}'.")
                    }
                    srx_policy::PolicyVerdict::RequireApproval { advice_reason, .. } => {
                        format!("Agent policy requires approval for '{tool}': {advice_reason}.")
                    }
                    srx_policy::PolicyVerdict::RequireDeclassification { .. } => {
                        format!("Agent policy requires declassification for '{tool}'.")
                    }
                    srx_policy::PolicyVerdict::Forbid { rule_id } => {
                        format!("Agent policy blocked tool '{tool}' ({rule_id}).")
                    }
                };
            }
            "agent: append note" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let custom = self.editor_line_buf.trim().to_owned();
                let _ = self.append_zed_agent_note(&custom)?;
                if !custom.is_empty() {
                    self.editor_line_buf.clear();
                }
            }
            "agent: clear transcript" => {
                self.clear_zed_agent_transcript()?;
            }
            "prediction: accept full" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                if self.zed_prediction.active().is_some() {
                    let applied_meta = if let Some(doc) = self.workspace.active_doc.as_mut() {
                        if let Some(applied) = doc
                            .record_change("editor.accept_prediction", |doc| {
                                self.zed_prediction.accept_full(&mut doc.buffer, kiosk)
                            })?
                        {
                            let _ = self.zed_collab.on_local_edit();
                            Some((doc.rel_path.clone(), doc.cursor_line + 1, applied.len()))
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some((path, line_no, n)) = applied_meta {
                        let author = UiDeltaAuthor::Agent {
                            model: "edit-prediction".to_owned(),
                            profile: self.oc.agent_profile.label().to_ascii_lowercase(),
                            acp_source: None,
                        };
                        let _ = self.zed_delta.record_edit_op(
                            author.clone(),
                            &path,
                            line_no,
                            line_no,
                            0,
                            "Accepted edit prediction",
                            kiosk,
                        );
                        self.sync_delta_record_op(
                            &author,
                            &path,
                            line_no,
                            line_no,
                            0,
                            "Accepted edit prediction",
                        );
                        self.workspace.sync_active_doc_into_map();
                        self.refresh_active_code_lenses();
                        self.status_message = format!("Accepted edit prediction ({n} B).");
                    }
                } else {
                    self.ide_accept_tab_full();
                }
            }
            "prediction: dismiss" => {
                self.zed_prediction.dismiss();
                self.ide_assist.ide_completion.dismiss();
                self.status_message = "Edit prediction dismissed.".to_owned();
            }
            "debug: continue" => {
                self.dispatch_dap_step(DapStepAction::Continue, "continue", kiosk)?;
            }
            "debug: pause" => {
                self.dispatch_dap_step(DapStepAction::Pause, "pause", kiosk)?;
            }
            "debug: step over" => {
                self.dispatch_dap_step(DapStepAction::StepOver, "step over", kiosk)?;
            }
            "debug: step into" => {
                self.dispatch_dap_step(DapStepAction::StepInto, "step into", kiosk)?;
            }
            "debug: step out" => {
                self.dispatch_dap_step(DapStepAction::StepOut, "step out", kiosk)?;
            }
            "debug: stop" => {
                self.dispatch_dap_step(DapStepAction::Stop, "stop", kiosk)?;
            }
            "debug: toggle breakpoint" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some((rel_path, line_1based)) = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|doc| (doc.rel_path.clone(), doc.cursor_line.saturating_add(1)))
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                let enabled = self.toggle_breakpoint_at_line(&rel_path, line_1based)?;
                let line_u32 = u32::try_from(line_1based).unwrap_or(u32::MAX);
                if let Some(bp) = self
                    .shell
                    .subsystems_mut()
                    .debug
                    .breakpoints
                    .iter_mut()
                    .find(|bp| bp.path == rel_path && bp.line == line_u32)
                {
                    bp.enabled = enabled;
                } else {
                    let _ = self.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::DebugAddBreakpoint {
                            path: rel_path.clone(),
                            line: line_u32,
                            kind: crate::subsystems::BreakpointKind::Line,
                        },
                    );
                }
                if let Some(sid) = self.zed_dap.session_id.clone()
                    && sid.starts_with("dap-")
                    && let Some(dir) = self.shell.daemon_state_dir()
                {
                    let file_bps: Vec<srx_proto::DapBreakpointInputDto> = self
                        .zed_dap
                        .breakpoints()
                        .iter()
                        .filter(|bp| bp.enabled && bp.rel_path == rel_path)
                        .map(|bp| {
                            let (condition, log_message) = match &bp.kind {
                                crate::zed_runtime::DapBreakpointKind::Conditional(c) => {
                                    (Some(c.clone()), None)
                                }
                                crate::zed_runtime::DapBreakpointKind::Logpoint(m) => {
                                    (None, Some(m.clone()))
                                }
                                _ => (None, None),
                            };
                            srx_proto::DapBreakpointInputDto {
                                line: u32::try_from(bp.line_1based).unwrap_or(u32::MAX),
                                condition,
                                log_message,
                            }
                        })
                        .collect();
                    let req = srx_proto::DapSetBreakpointsReq {
                        session_id: sid,
                        file_path: rel_path,
                        breakpoints: file_bps,
                    };
                    let _ = self.dispatch_bg_ipc(move || {
                        let _ = DesktopDaemonClient::new(dir).dap_set_breakpoints(&req);
                        Box::new(|_view| {})
                    });
                }
            }
            "debug: evaluate" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let raw_buf = self.editor_line_buf.trim().to_owned();
                let expr = if !raw_buf.is_empty() {
                    raw_buf
                } else {
                    self.workspace
                        .active_doc
                        .as_ref()
                        .map(|d| {
                            let line_txt =
                                d.buffer.line_utf8(d.cursor_line as u64).unwrap_or_default();
                            active_ident_at_cursor(&line_txt, d.cursor_col)
                        })
                        .unwrap_or_default()
                };
                if expr.is_empty() {
                    return Err(SurfaceError::Platform(
                        "no expression to evaluate".to_owned(),
                    ));
                }
                if expr.chars().any(srx_proto::is_invisible_or_control) {
                    return Err(SurfaceError::Platform(
                        "expression contains invisible or control characters".to_owned(),
                    ));
                }
                self.zed_dap.add_watch(expr.clone(), kiosk)?;
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(sid) = self
                        .zed_dap
                        .session_id
                        .clone()
                        .filter(|s| s.starts_with("dap-"))
                {
                    let frame_id = self.zed_dap.call_stack.first().map(|f| f.id);
                    let expr_req = expr.clone();
                    self.status_message = format!("Evaluating '{expr}'...");
                    let _ = self.dispatch_bg_ipc(move || {
                        let res = DesktopDaemonClient::new(dir).dap_evaluate(
                            &srx_proto::DapEvaluateReq {
                                session_id: sid,
                                expression: expr_req.clone(),
                                frame_id,
                                context: Some("watch".to_owned()),
                                approval_granted: false,
                            },
                        );
                        Box::new(move |view| match res {
                            Ok(resp) => {
                                view.zed_dap.set_watch_result(&expr_req, &resp.result);
                                view.zed_dap.push_console_line(&format!(
                                    "eval {expr_req} = {}",
                                    resp.result
                                ));
                                view.status_message =
                                    format!("Watch '{expr_req}' = {}", resp.result);
                            }
                            Err(err) => {
                                view.zed_dap
                                    .push_console_line(&format!("eval {expr_req} error: {err}"));
                                view.status_message = format!("DAP evaluate failed: {err}");
                            }
                        })
                    });
                } else {
                    self.zed_dap.set_watch_result(&expr, "(session idle)");
                    self.zed_dap.push_console_line(&format!("watch {expr}"));
                    self.status_message = format!("Added watch expression '{expr}'.");
                }
            }
            "debug: refresh stack" => {
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(sid) = self
                        .zed_dap
                        .session_id
                        .clone()
                        .filter(|s| s.starts_with("dap-"))
                {
                    self.status_message = "Refreshing DAP stack and variables...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let client = DesktopDaemonClient::new(dir);
                        let st = client.dap_stack_trace(&srx_proto::DapStackTraceReq {
                            session_id: sid.clone(),
                            thread_id: None,
                            start_frame: None,
                            levels: Some(32),
                        });
                        let vars = st.as_ref().ok().and_then(|s| {
                            let fid = s.frames.first()?.id;
                            client
                                .dap_variables(&srx_proto::DapVariablesReq {
                                    session_id: sid,
                                    frame_id: fid,
                                    variables_reference: None,
                                })
                                .ok()
                        });
                        Box::new(move |view| match st {
                            Ok(resp) => {
                                view.zed_dap.call_stack = resp
                                    .frames
                                    .into_iter()
                                    .map(|f| crate::zed_runtime::DapStackFrame {
                                        id: f.id,
                                        name: f.name,
                                        rel_path: f.source_path,
                                        line_1based: f.line as usize,
                                    })
                                    .collect();
                                if let Some(vresp) = vars {
                                    view.zed_dap.variables = vresp
                                        .variables
                                        .into_iter()
                                        .map(|v| crate::zed_runtime::DapVariable {
                                            name: v.name,
                                            value: v.value,
                                            ty: v.ty,
                                        })
                                        .collect();
                                }
                                view.status_message = format!(
                                    "Refreshed DAP: {} frame(s), {} variable(s).",
                                    view.zed_dap.call_stack.len(),
                                    view.zed_dap.variables.len()
                                );
                            }
                            Err(err) => {
                                view.status_message = format!("DAP refresh failed: {err}");
                            }
                        })
                    });
                } else {
                    self.status_message = format!(
                        "Debug stack: {} frame(s), {} variable(s).",
                        self.zed_dap.call_stack.len(),
                        self.zed_dap.variables.len()
                    );
                }
            }
            "debug: clear console" => {
                self.zed_dap.clear_console(kiosk)?;
                self.shell.subsystems_mut().debug.console_lines.clear();
                self.status_message = "Cleared debug console.".to_owned();
            }
            "debug: clear breakpoints" => {
                let n = self.zed_dap.clear_breakpoints(kiosk)?;
                self.shell.subsystems_mut().debug.breakpoints.clear();
                self.status_message = format!("Cleared {n} breakpoint(s).");
            }
            "repl: grant trust" => {
                self.zed_repl.grant_trust("local-user", kiosk)?;
                self.status_message = "Granted interactive REPL trust for workspace.".to_owned();
            }
            "repl: run cell" => {
                let _ = self.run_repl_code(false)?;
            }
            "repl: run selection" => {
                let _ = self.run_repl_code(true)?;
            }
            "repl: interrupt" => {
                let active_sid = self.zed_repl.session_id.clone();
                self.zed_repl.interrupt(kiosk)?;
                if self.shell.daemon_state_dir().is_some()
                    && let Some(sid) = active_sid
                {
                    let _ = self
                        .shell
                        .dispatch_live_action(DesktopLiveAction::WriteSession(SessionWriteReq {
                            session_id: sid,
                            data_utf8: "\x03".to_owned(),
                        }));
                }
                self.mark_region_dirty(PartRegion::DiffDrawer);
                self.status_message = "Interrupted REPL kernel.".to_owned();
            }
            "repl: restart" => {
                let old_sid = self.zed_repl.session_id.clone();
                self.zed_repl.restart(kiosk)?;
                if self.shell.daemon_state_dir().is_some()
                    && let Some(sid) = old_sid
                {
                    let _ = self
                        .shell
                        .dispatch_live_action(DesktopLiveAction::KillSession(
                            srx_proto::SessionKillReq { session_id: sid },
                        ));
                }
                self.mark_region_dirty(PartRegion::DiffDrawer);
                self.status_message = "Restarted REPL kernel.".to_owned();
            }
            "repl: clear outputs" => {
                let n = self.zed_repl.clear_outputs(kiosk)?;
                self.status_message = format!("Cleared {n} REPL cell output(s).");
            }
            "repl: revoke trust" => {
                self.zed_repl.revoke_trust(kiosk)?;
                self.status_message = "Revoked interactive REPL trust.".to_owned();
            }
            "repl: next cell" => {
                let _ = self.jump_to_repl_cell(true)?;
            }
            "repl: prev cell" => {
                let _ = self.jump_to_repl_cell(false)?;
            }
            "tests: discover" => {
                let _ = self.discover_tests_in_active_file()?;
            }
            "tests: discover workspace" => {
                let _ = self.discover_workspace_rust_tests()?;
            }
            "tests: run all" => {
                let _ = self.run_tests_batch(false)?;
            }
            "tests: run failed" => {
                let _ = self.run_tests_batch(true)?;
            }
            "tests: rerun last" => {
                let _ = self.rerun_last_tests()?;
            }
            "tests: filter all" => {
                self.shell.subsystems_mut().tests.set_status_filter(None);
                self.status_message = "Test filter: All.".to_owned();
            }
            "tests: filter failed" => {
                self.shell
                    .subsystems_mut()
                    .tests
                    .set_status_filter(Some(srx_editor::TestCaseStatus::Failed));
                self.status_message = "Test filter: Failed.".to_owned();
            }
            "tests: filter passed" => {
                self.shell
                    .subsystems_mut()
                    .tests
                    .set_status_filter(Some(srx_editor::TestCaseStatus::Passed));
                self.status_message = "Test filter: Passed.".to_owned();
            }
            "remote: list" => {
                self.inspector_open = true;
                self.active_drawer_tool = srx_kit::ToolId::BackgroundTasks;
                if let Some(dir) = self.shell.daemon_state_dir() {
                    self.status_message = "Syncing remote machines from daemon...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let res = DesktopDaemonClient::new(dir).list_machines();
                        Box::new(move |view| match res {
                            Ok(records) => {
                                let total = view.zed_remote.sync_from_machines(&records);
                                let connected = view
                                    .zed_remote
                                    .sessions()
                                    .iter()
                                    .filter(|s| s.connected)
                                    .count();
                                view.status_message = format!(
                                    "Remote sessions: {connected}/{total} connected (synced from daemon)."
                                );
                            }
                            Err(err) => {
                                view.status_message = format!("Remote machine sync failed: {err}");
                            }
                        })
                    });
                } else {
                    let total = self.zed_remote.sessions().len();
                    let connected = self
                        .zed_remote
                        .sessions()
                        .iter()
                        .filter(|s| s.connected)
                        .count();
                    self.status_message = format!(
                        "Remote sessions: {connected}/{total} connected (SSH, WSL 2 vsock, DevContainer)."
                    );
                }
            }
            "remote: connect" => {
                let entry = self
                    .zed_remote
                    .sessions()
                    .iter()
                    .find(|s| !s.connected)
                    .cloned()
                    .unwrap_or_else(|| crate::zed_runtime::RemoteSessionEntry {
                        id: "ssh-local".to_owned(),
                        label: "ssh-local".to_owned(),
                        kind: crate::zed_runtime::RemoteTargetKind::Ssh,
                        transport: "ssh".to_owned(),
                        trusted: true,
                        connected: false,
                        forwarded_ports: Vec::new(),
                    });
                let label = entry.label.clone();
                self.zed_remote.connect(entry, kiosk)?;
                self.status_message = format!("Connected remote session '{label}'.");
            }
            "remote: disconnect" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let id = self
                    .zed_remote
                    .sessions()
                    .iter()
                    .find(|s| s.connected)
                    .map(|s| s.id.clone())
                    .ok_or_else(|| {
                        SurfaceError::Platform("no connected remote session".to_owned())
                    })?;
                self.zed_remote.disconnect(&id, kiosk)?;
                self.status_message = format!("Disconnected remote session '{id}'.");
            }
            "remote: forward port" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let raw = self.editor_line_buf.trim();
                let port: u16 = if raw.is_empty() {
                    8080
                } else {
                    raw.parse::<u16>()
                        .map_err(|_| SurfaceError::Platform(format!("invalid port '{raw}'")))?
                };
                let id = self
                    .zed_remote
                    .sessions()
                    .first()
                    .map(|s| s.id.clone())
                    .ok_or_else(|| {
                        SurfaceError::Platform("no remote session available".to_owned())
                    })?;
                self.zed_remote.forward_port(&id, port, kiosk)?;
                self.status_message = format!("Forwarded port {port} on '{id}'.");
            }
            "extensions: manage" => {
                let _ = self.open_tool(srx_kit::ToolId::Plugins);
                self.status_message = "Opened signed WASI 0.3 extensions view.".to_owned();
            }
            "extensions: install" => {
                let raw = self.editor_line_buf.trim().to_owned();
                let _ = self.install_wasi_extension_spec(&raw)?;
            }
            "extensions: toggle" => {
                let buf = self.editor_line_buf.trim();
                let id = if !buf.is_empty() {
                    buf.to_owned()
                } else {
                    self.zed_extensions
                        .extensions()
                        .first()
                        .map(|e| e.id.clone())
                        .ok_or_else(|| {
                            SurfaceError::Platform("no WASI extension installed".to_owned())
                        })?
                };
                let _ = self.toggle_wasi_extension_by_id(&id)?;
            }
            "extensions: uninstall" => {
                let buf = self.editor_line_buf.trim();
                let id = if !buf.is_empty() {
                    buf.to_owned()
                } else {
                    self.zed_extensions
                        .extensions()
                        .first()
                        .map(|e| e.id.clone())
                        .ok_or_else(|| {
                            SurfaceError::Platform("no WASI extension installed".to_owned())
                        })?
                };
                self.uninstall_wasi_extension_by_id(&id)?;
            }
            "extensions: enable all" => {
                let n = self.zed_extensions.set_all_enabled(true, kiosk)?;
                self.status_message = format!("Enabled {n} WASI extension(s).");
            }
            "extensions: disable all" => {
                let n = self.zed_extensions.set_all_enabled(false, kiosk)?;
                self.status_message = format!("Disabled {n} WASI extension(s).");
            }
            "collab: toggle follow" => {
                if self.zed_collab.following_peer.is_some() {
                    self.zed_collab.unfollow();
                    if let Some(dir) = self.shell.daemon_state_dir() {
                        let _ = self.dispatch_bg_ipc(move || {
                            let _ = DesktopDaemonClient::new(dir).collab_follow(
                                &srx_proto::CollabFollowReq {
                                    target_node_id: None,
                                },
                            );
                            Box::new(|_| {})
                        });
                    }
                    self.status_message = "Unfollowed P2P peer.".to_owned();
                } else if let Some(peer_id) = self.zed_collab.peers().keys().next().cloned() {
                    self.follow_and_jump_to_peer(&peer_id)?;
                } else {
                    self.status_message = "No remote P2P peers available to follow.".to_owned();
                }
            }
            "collab: toggle mute" => {
                let muted = self.zed_collab.toggle_mute(kiosk)?;
                if self.zed_collab.in_call
                    && let Some(dir) = self.shell.daemon_state_dir()
                {
                    let room_id = self.effective_collab_room_id();
                    let deafened = self.zed_collab.local_deafened;
                    let _ = self.dispatch_bg_ipc(move || {
                        let _ = DesktopDaemonClient::new(dir).collab_voice_state(
                            &srx_proto::CollabVoiceStateReq {
                                room_id,
                                muted,
                                deafened,
                            },
                        );
                        Box::new(|_| {})
                    });
                }
                self.status_message = if muted {
                    "P2P call muted.".to_owned()
                } else {
                    "P2P call unmuted.".to_owned()
                };
            }
            "collab: create channel" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let raw = self.editor_line_buf.trim().to_owned();
                let name = if raw.is_empty() {
                    "general".to_owned()
                } else {
                    raw.clone()
                };
                let slug: String = name
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                let id = if slug.is_empty() {
                    "general".to_owned()
                } else {
                    slug
                };
                self.zed_collab
                    .create_channel(id.clone(), name.clone(), kiosk)?;
                if !raw.is_empty() {
                    self.editor_line_buf.clear();
                }
                self.status_message = format!("Created collab channel '{name}' ({id}).");
            }
            "collab: switch channel" => {
                let ids: Vec<String> = self.zed_collab.channels().keys().cloned().collect();
                if ids.is_empty() {
                    return Err(SurfaceError::Platform(
                        "no collab channels available".to_owned(),
                    ));
                }
                let next_idx = self
                    .zed_collab
                    .active_channel_id
                    .as_deref()
                    .and_then(|cur| ids.iter().position(|id| id == cur))
                    .map_or(0, |i| (i + 1) % ids.len());
                let next_id = ids[next_idx].clone();
                self.zed_collab.select_channel(&next_id)?;
                self.status_message = format!("Switched collab channel to '{next_id}'.");
            }
            "collab: toggle screen share" => {
                let _ = self.toggle_collab_screen_share()?;
            }
            "collab: set relay" => {
                let raw = self.editor_line_buf.trim().to_owned();
                self.set_collab_relay_url(&raw)?;
                if !raw.is_empty() {
                    self.editor_line_buf.clear();
                }
            }
            "replay: inspect" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                if let Some(dir) = self.shell.daemon_state_dir() {
                    let Some(session_id) = self.active_frontier_session_id() else {
                        self.status_message =
                            "No active session selected. Select a session before inspecting replay tape."
                                .to_owned();
                        return Ok(());
                    };
                    self.status_message = "Inspecting replay tape...".to_owned();
                    let req = serde_json::json!({
                        "session_id": session_id,
                        "limit": 50
                    });
                    let _ = self.dispatch_bg_ipc(move || {
                        let result = DesktopDaemonClient::new(dir)
                            .frontier_call_json(srx_proto::rpc_kind::CMD_REPLAY_TAPE_INSPECT, &req);
                        Box::new(move |view| {
                            view.status_message = match result {
                                Ok(v) => format!(
                                    "Replay turns: {}",
                                    v["turns"].as_array().map_or(0, Vec::len)
                                ),
                                Err(e) => format!("Replay inspect failed: {e}"),
                            };
                        })
                    });
                } else {
                    self.status_message =
                        "Standalone mode (no srxd state dir). Use `srx frontier replay-inspect`."
                            .to_owned();
                }
            }
            "outbox: list" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                if let Some(dir) = self.shell.daemon_state_dir() {
                    let Some(branch_id) = self.active_frontier_branch_id() else {
                        self.status_message =
                            "No active branch or worktree selected. Select a worktree before listing shadow outbox."
                                .to_owned();
                        return Ok(());
                    };
                    self.status_message = "Listing shadow outbox...".to_owned();
                    let req = serde_json::json!({
                        "branch_id": branch_id,
                        "state": serde_json::Value::Null,
                        "limit": 50
                    });
                    let _ = self.dispatch_bg_ipc(move || {
                        let result = DesktopDaemonClient::new(dir)
                            .frontier_call_json(srx_proto::rpc_kind::CMD_OUTBOX_LIST, &req);
                        Box::new(move |view| {
                            view.status_message = match result {
                                Ok(v) => format!(
                                    "Outbox entries: {}",
                                    v["entries"].as_array().map_or(0, Vec::len)
                                ),
                                Err(e) => format!("Outbox list failed: {e}"),
                            };
                        })
                    });
                } else {
                    self.status_message =
                        "Standalone mode (no srxd state dir). Use `srx frontier outbox-list`."
                            .to_owned();
                }
            }
            "outbox: discard" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                if let Some(dir) = self.shell.daemon_state_dir() {
                    let (Some(session_id), Some(keep_branch_id)) = (
                        self.active_frontier_session_id(),
                        self.active_frontier_branch_id(),
                    ) else {
                        self.status_message =
                            "No active session and branch selected. Select both before discarding sibling outboxes."
                                .to_owned();
                        return Ok(());
                    };
                    self.status_message = "Discarding sibling shadow outboxes...".to_owned();
                    let req = serde_json::json!({
                        "session_id": session_id,
                        "keep_branch_id": keep_branch_id,
                        "now_ns": frontier_now_ns()
                    });
                    let _ = self.dispatch_bg_ipc(move || {
                        let result = DesktopDaemonClient::new(dir)
                            .frontier_call_json(srx_proto::rpc_kind::CMD_OUTBOX_DISCARD, &req);
                        Box::new(move |view| {
                            view.status_message = match result {
                                Ok(v) => format!(
                                    "Discarded outbox entries: {}",
                                    v["discarded_count"].as_u64().unwrap_or(0)
                                ),
                                Err(e) => format!("Outbox discard failed: {e}"),
                            };
                        })
                    });
                } else {
                    self.status_message =
                        "Standalone mode (no srxd state dir). Use `srx frontier outbox-discard`."
                            .to_owned();
                }
            }
            "cache: explain" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                if let Some(dir) = self.shell.daemon_state_dir() {
                    self.status_message = "Explaining prompt-cache prefix economics...".to_owned();
                    let spec = srx_proto::KvPrefixLeaseSpec {
                        lease_id: [0u8; 16],
                        provider_id: "default".to_owned(),
                        model_id: "default".to_owned(),
                        prefix_sha256: [0u8; 32],
                        prefix_tokens: 4_096,
                        ttl_secs: srx_proto::DEFAULT_KV_PREFIX_LEASE_TTL_SECS,
                        write_premium_bp: 2_500,
                        read_discount_bp: 9_000,
                        min_cache_tokens: 1_024,
                        trust_rank: srx_proto::TrustRank::VerifiedArtifact,
                        isolated_cache_key: false,
                    };
                    let req = serde_json::json!({
                        "spec": spec,
                        "expected_hit_rate_bp": 2_500,
                        "now_ns": serde_json::Value::Null
                    });
                    let _ = self.dispatch_bg_ipc(move || {
                        let result = DesktopDaemonClient::new(dir)
                            .frontier_call_json(srx_proto::rpc_kind::CMD_CACHE_EXPLAIN, &req);
                        Box::new(move |view| {
                            view.status_message = match result {
                                Ok(v) => format!(
                                    "Cache breakeven_bp={} admitted={}",
                                    v["breakeven_hit_rate_bp"].as_u64().unwrap_or(0),
                                    v["admitted"].as_bool().unwrap_or(false)
                                ),
                                Err(e) => format!("Cache explain failed: {e}"),
                            };
                        })
                    });
                } else {
                    self.status_message =
                        "Standalone mode (no srxd state dir). Use `srx frontier cache-explain`."
                            .to_owned();
                }
            }
            "rules: list" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                if let Some(dir) = self.shell.daemon_state_dir() {
                    self.status_message = "Listing local AST rules...".to_owned();
                    let req = serde_json::json!({ "state": serde_json::Value::Null });
                    let _ = self.dispatch_bg_ipc(move || {
                        let result = DesktopDaemonClient::new(dir)
                            .frontier_call_json(srx_proto::rpc_kind::CMD_RULE_LIST, &req);
                        Box::new(move |view| {
                            view.status_message = match result {
                                Ok(v) => format!(
                                    "Local AST rules: {}",
                                    v["rules"].as_array().map_or(0, Vec::len)
                                ),
                                Err(e) => format!("Rules list failed: {e}"),
                            };
                        })
                    });
                } else {
                    self.status_message =
                        "Standalone mode (no srxd state dir). Use `srx frontier rules-list`."
                            .to_owned();
                }
            }
            "rules: inspect" => {
                self.dispatch_frontier_rule_action("inspect", None, kiosk)?;
            }
            "rules: promote" => {
                self.dispatch_frontier_rule_action("promote", None, kiosk)?;
            }
            "rules: quarantine" => {
                self.dispatch_frontier_rule_action("quarantine", None, kiosk)?;
            }
            "collab: join room" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some(raw_relay) = self.zed_collab.relay_url.clone() else {
                    return Err(SurfaceError::Platform(
                        "configure a self-hosted relay URL before joining a room".to_owned(),
                    ));
                };
                let validated = srx_policy::validate_relay_authority(raw_relay.trim())
                    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
                let thread_id = self.effective_collab_room_id();
                if let Some(dir) = self.shell.daemon_state_dir() {
                    let canonical_url = validated.canonical_url;
                    self.status_message = "Joining collaboration room...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let result =
                            DesktopDaemonClient::new(dir).collab_join(&srx_proto::CollabJoinReq {
                                thread_id,
                                relay_url: Some(canonical_url.clone()),
                                egress: srx_proto::EgressTier::InternetRelay,
                                plane: srx_proto::SocketPlane::Client,
                                proto_version: srx_proto::ProtoVersion::CURRENT,
                            });
                        Box::new(move |view| match result {
                            Ok(resp) => {
                                view.zed_collab.active_room_id = Some(resp.room_id);
                                view.zed_collab.relay_url = Some(canonical_url);
                                view.zed_collab.in_call = true;
                                view.status_message = "Joined collaboration room.".to_owned();
                            }
                            Err(e) => {
                                if !view.zed_collab.in_call {
                                    view.zed_collab.active_room_id = None;
                                }
                                view.status_message = format!("Join room failed: {e}");
                            }
                        })
                    });
                } else {
                    self.zed_collab.active_room_id = Some(thread_id);
                    self.zed_collab.relay_url = Some(validated.canonical_url);
                    self.zed_collab.in_call = true;
                    self.status_message = "Joined collaboration room.".to_owned();
                }
            }
            "collab: toggle deafen" => {
                let deafened = self.zed_collab.toggle_deafen(kiosk)?;
                if self.zed_collab.in_call
                    && let Some(dir) = self.shell.daemon_state_dir()
                {
                    let room_id = self.effective_collab_room_id();
                    let muted = self.zed_collab.local_muted;
                    let _ = self.dispatch_bg_ipc(move || {
                        let _ = DesktopDaemonClient::new(dir).collab_voice_state(
                            &srx_proto::CollabVoiceStateReq {
                                room_id,
                                muted,
                                deafened,
                            },
                        );
                        Box::new(|_| {})
                    });
                }
                self.status_message = if deafened {
                    "P2P call deafened (muted).".to_owned()
                } else {
                    "P2P call undeafened.".to_owned()
                };
            }
            "collab: sync cursors" => {
                if let Some(dir) = self.shell.daemon_state_dir() {
                    let room_id = self.effective_collab_room_id();
                    self.status_message = "Syncing remote peer cursors...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let result = DesktopDaemonClient::new(dir).collab_peer_cursors(
                            &srx_proto::CollabPeerCursorsReq {
                                room_id,
                                doc_id: None,
                            },
                        );
                        Box::new(move |view| match result {
                            Ok(resp) => {
                                let count = view.apply_collab_peer_cursors(resp.cursors);
                                view.status_message =
                                    format!("Synced {count} remote peer cursor(s).");
                            }
                            Err(err) => {
                                view.status_message = format!("Sync peer cursors failed: {err}");
                            }
                        })
                    });
                } else {
                    self.status_message = "Synced 0 remote peer cursor(s).".to_owned();
                }
            }
            "collab: copy p2p invite" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                if let Some(dir) = self.shell.daemon_state_dir() {
                    let room_id = self.effective_collab_room_id();
                    self.status_message = "Fetching P2P invite...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let result = DesktopDaemonClient::new(dir)
                            .collab_p2p_info(&srx_proto::CollabP2pInfoReq { room_id });
                        Box::new(move |view| match result {
                            Ok(resp) if resp.active && !resp.endpoint_addr_json.is_empty() => {
                                let peers = resp.connected_peers;
                                view.zed_collab.p2p_invite_json = Some(resp.endpoint_addr_json);
                                view.status_message =
                                    format!("P2P invite ready ({peers} peer(s) connected).");
                            }
                            Ok(_) => {
                                view.zed_collab.p2p_invite_json = None;
                                view.status_message =
                                    "P2P worker inactive; join a room first.".to_owned();
                            }
                            Err(err) => {
                                view.status_message = format!("P2P invite failed: {err}");
                            }
                        })
                    });
                } else {
                    self.status_message = "P2P invite unavailable (daemon offline).".to_owned();
                }
            }
            "collab: add p2p peer" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some(peer_json) = self.zed_collab.pending_peer_addr_json.clone() else {
                    return Err(SurfaceError::Platform(
                        "no pending P2P peer endpoint JSON".to_owned(),
                    ));
                };
                if peer_json.trim().is_empty()
                    || peer_json.len() > 8_192
                    || peer_json
                        .chars()
                        .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
                {
                    return Err(SurfaceError::Platform(
                        "invalid P2P peer endpoint JSON".to_owned(),
                    ));
                }
                if let Some(dir) = self.shell.daemon_state_dir() {
                    let room_id = self.effective_collab_room_id();
                    self.status_message = "Adding P2P peer...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let result = DesktopDaemonClient::new(dir).collab_add_peer(
                            &srx_proto::CollabAddPeerReq {
                                room_id,
                                peer_addr_json: peer_json,
                            },
                        );
                        Box::new(move |view| match result {
                            Ok(resp) if resp.accepted => {
                                view.zed_collab.pending_peer_addr_json = None;
                                view.status_message =
                                    format!("Added P2P peer ({} connected).", resp.connected_peers);
                            }
                            Ok(_) => {
                                view.status_message = "P2P peer rejected by worker.".to_owned();
                            }
                            Err(err) => {
                                view.status_message = format!("Add P2P peer failed: {err}");
                            }
                        })
                    });
                } else {
                    self.status_message = "Cannot add P2P peer (daemon offline).".to_owned();
                }
            }
            "collab: leave room" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                if let Some(dir) = self.shell.daemon_state_dir() {
                    let room_id = self.effective_collab_room_id();
                    let _ = self.dispatch_bg_ipc(move || {
                        let _ = DesktopDaemonClient::new(dir)
                            .collab_leave(&srx_proto::CollabLeaveReq { room_id });
                        Box::new(|_| {})
                    });
                }
                self.zed_collab.active_room_id = None;
                self.zed_collab.in_call = false;
                self.zed_collab.local_muted = false;
                self.zed_collab.local_deafened = false;
                self.zed_collab.following_peer = None;
                self.zed_collab.relay_url = None;
                self.status_message = "Left collaboration room.".to_owned();
            }
            "view: toggle minimap" => {
                self.minimap_visible = !self.minimap_visible;
                self.status_message = format!(
                    "Minimap {}.",
                    if self.minimap_visible {
                        "shown"
                    } else {
                        "hidden"
                    }
                );
            }
            "view: toggle word wrap" => {
                let _ = self.toggle_word_wrap()?;
            }
            "view: toggle sidebar" => {
                self.sidebar_collapsed = !self.sidebar_collapsed;
                if self.shell.layout.mode == WorkspaceMode::ThreadFirst {
                    self.sync_tab_strip_guards();
                    let _ = crate::gpui::tabs::toggle_strip_shortcut(&mut self.tab_strip);
                }
                self.status_message = format!(
                    "Sidebar {}.",
                    if self.sidebar_collapsed {
                        "hidden"
                    } else {
                        "shown"
                    }
                );
            }
            "view: toggle tab strip orientation" => {
                self.toggle_tab_strip_orientation();
                self.status_message =
                    format!("Tab strip orientation: {:?}.", self.tab_strip.orientation);
            }
            "view: toggle tab strip auto-hide" => {
                self.toggle_tab_strip_auto_hide();
                self.status_message =
                    format!("Tab strip visibility: {:?}.", self.tab_strip.visibility);
            }
            "view: toggle breadcrumbs" => {
                self.breadcrumbs_visible = !self.breadcrumbs_visible;
                self.status_message = format!(
                    "Breadcrumbs {}.",
                    if self.breadcrumbs_visible {
                        "shown"
                    } else {
                        "hidden"
                    }
                );
            }
            "view: toggle sticky scroll" => {
                self.sticky_scroll_visible = !self.sticky_scroll_visible;
                self.status_message = format!(
                    "Sticky scroll {}.",
                    if self.sticky_scroll_visible {
                        "shown"
                    } else {
                        "hidden"
                    }
                );
            }
            "view: toggle outline" => {
                self.outline_visible = !self.outline_visible;
                self.status_message = format!(
                    "Outline {}.",
                    if self.outline_visible {
                        "shown"
                    } else {
                        "hidden"
                    }
                );
            }
            "view: toggle multi-file diff" => {
                self.shell
                    .dispatch_ide_action(crate::ide::IdeAction::ToggleMultiDiff)?;
                self.multi_diff_visible = !self.multi_diff_visible;
                self.status_message = format!(
                    "Multi-file diff {}.",
                    if self.multi_diff_visible {
                        "enabled"
                    } else {
                        "disabled"
                    }
                );
            }
            "panel: terminal" => {
                self.bottom_drawer_tab = srx_kit::BottomPanelTab::Terminal;
                self.terminal_drawer_open = true;
                self.status_message = "Bottom panel: Terminal.".to_owned();
            }
            "panel: problems" => {
                self.bottom_drawer_tab = srx_kit::BottomPanelTab::Problems;
                self.terminal_drawer_open = true;
                self.status_message = "Bottom panel: Problems.".to_owned();
            }
            "panel: output" => {
                self.bottom_drawer_tab = srx_kit::BottomPanelTab::Output;
                self.terminal_drawer_open = true;
                self.status_message = "Bottom panel: Output.".to_owned();
            }
            "panel: debug console" => {
                self.bottom_drawer_tab = srx_kit::BottomPanelTab::DebugConsole;
                self.terminal_drawer_open = true;
                self.status_message = "Bottom panel: Debug Console.".to_owned();
            }
            "panel: tasks" => {
                self.bottom_drawer_tab = srx_kit::BottomPanelTab::Tasks;
                self.terminal_drawer_open = true;
                self.status_message = "Bottom panel: Tasks.".to_owned();
            }
            "panel: processes" => {
                self.bottom_drawer_tab = srx_kit::BottomPanelTab::Processes;
                self.terminal_drawer_open = true;
                self.status_message = "Bottom panel: Processes.".to_owned();
            }
            "sidebar: explorer" => {
                self.set_activity_bar_view(crate::gpui_app::ActivityBarView::Explorer);
            }
            "sidebar: search" => {
                self.set_activity_bar_view(crate::gpui_app::ActivityBarView::Search);
            }
            "sidebar: scm" => {
                self.set_activity_bar_view(crate::gpui_app::ActivityBarView::SourceControl);
            }
            "sidebar: debug" => {
                self.set_activity_bar_view(crate::gpui_app::ActivityBarView::RunDebug);
            }
            "sidebar: testing" => {
                self.set_activity_bar_view(crate::gpui_app::ActivityBarView::Testing);
            }
            "sidebar: extensions" => {
                self.set_activity_bar_view(crate::gpui_app::ActivityBarView::Extensions);
            }
            "preview: markdown sync" => {
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::PreviewSetMode(
                        crate::subsystems::PreviewSurfaceMode::Markdown,
                    ),
                )?;
                self.preview_mode = crate::subsystems::PreviewSurfaceMode::Markdown;
                self.status_message = "Preview mode: Markdown Sync.".to_owned();
            }
            "preview: visual pdf" => {
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::PreviewSetMode(
                        crate::subsystems::PreviewSurfaceMode::Pdf,
                    ),
                )?;
                self.preview_mode = crate::subsystems::PreviewSurfaceMode::Pdf;
                self.status_message = "Preview mode: Visual PDF.".to_owned();
            }
            "preview: media carousel" => {
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::PreviewSetMode(
                        crate::subsystems::PreviewSurfaceMode::Media,
                    ),
                )?;
                self.preview_mode = crate::subsystems::PreviewSurfaceMode::Media;
                self.status_message = "Preview mode: Media Carousel.".to_owned();
            }
            "preview: simple browser" => {
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::PreviewSetMode(
                        crate::subsystems::PreviewSurfaceMode::Browser,
                    ),
                )?;
                self.preview_mode = crate::subsystems::PreviewSurfaceMode::Browser;
                self.status_message = "Preview mode: Simple Browser.".to_owned();
            }
            "workspace: toggle trust" => {
                let next = !self.shell.subsystems().workspace_trust.trusted;
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::WorkspaceSetTrusted(next),
                )?;
                self.zed_delta.workspace_trusted = next;
                self.status_message = if next {
                    "Workspace marked Trusted.".to_owned()
                } else {
                    "Workspace switched to Restricted Mode.".to_owned()
                };
            }
            "tests: toggle watch" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::TestToggleWatch,
                )?;
                let enabled = self.shell.subsystems().tests.continuous_watch;
                self.status_message = if enabled {
                    "Test watch mode enabled.".to_owned()
                } else {
                    "Test watch mode disabled.".to_owned()
                };
            }
            "output: clear" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let output = &mut self.shell.subsystems_mut().output;
                let active = output.active_channel.clone();
                if let Some(lines) = output.channels.get_mut(&active) {
                    lines.clear();
                }
                self.status_message = format!("Cleared output channel: {active}.");
            }
            "output: cycle level" => {
                use crate::subsystems::OutputLogLevel;
                let output = &mut self.shell.subsystems_mut().output;
                let next = match output.min_level {
                    OutputLogLevel::Trace => OutputLogLevel::Info,
                    OutputLogLevel::Info => OutputLogLevel::Warn,
                    OutputLogLevel::Warn => OutputLogLevel::Error,
                    OutputLogLevel::Error => OutputLogLevel::Trace,
                };
                output.min_level = next;
                self.status_message = format!("Output minimum level: {next:?}.");
            }
            "notebook: close" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let nb = &mut self.shell.subsystems_mut().notebook;
                nb.document = None;
                nb.outline.clear();
                nb.selected_kernel = None;
                nb.variables.clear();
                self.status_message = "Closed notebook.".to_owned();
            }
            "marketplace: clear search" => {
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::MarketplaceSetQuery {
                        query: String::new(),
                    },
                )?;
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::MarketplaceSelectTap { tap: None },
                )?;
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::MarketplaceSelectShard { shard_id: None },
                )?;
                self.status_message = "Cleared marketplace search.".to_owned();
            }
            "profile: cycle" => {
                let trust = &self.shell.subsystems().workspace_trust;
                let idx = trust
                    .profiles
                    .iter()
                    .position(|p| p == &trust.active_profile)
                    .unwrap_or(0);
                let next = trust
                    .profiles
                    .get((idx + 1) % trust.profiles.len().max(1))
                    .cloned()
                    .unwrap_or_else(|| "Default".to_owned());
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::ProfileSwitch(next.clone()),
                )?;
                self.status_message = format!("Active profile: {next}.");
            }
            "zed: toggle relative line numbers" => {
                let on = self.zed_delta.toggle_relative_line_numbers(kiosk)?;
                self.status_message = if on {
                    "Relative line numbers enabled.".to_owned()
                } else {
                    "Relative line numbers disabled.".to_owned()
                };
            }
            "zed: toggle inline blame" => {
                let on = self.zed_delta.toggle_inline_blame();
                self.status_message = if on {
                    "Inline Agent Blame enabled.".to_owned()
                } else {
                    "Inline Agent Blame disabled.".to_owned()
                };
            }
            "zed: toggle project panel dock" => {
                let dock = self.zed_delta.toggle_project_panel_dock(kiosk)?;
                self.status_message = format!("File tree docked on {}.", dock.label());
            }
            "zed: toggle layout style" => {
                let style = self.zed_delta.toggle_layout_style();
                let mode = match style {
                    srx_kit::ZedLayoutStyle::Classic => WorkspaceMode::IdeFull,
                    srx_kit::ZedLayoutStyle::AgenticDelta => WorkspaceMode::ThreadFirst,
                };
                self.set_workspace_mode(mode);
                self.status_message = format!("Layout style: {}.", style.label());
            }
            "zed: cycle base keymap" => {
                let km = self.zed_delta.cycle_base_keymap(kiosk)?;
                self.apply_zed_base_keymap(km);
                self.status_message = format!("Base keymap: {}.", km.label());
            }
            "zed: cycle theme mode" => {
                let mode = self.zed_delta.cycle_theme_mode();
                self.apply_zed_theme_mode(mode);
                self.status_message = format!("Theme mode: {}.", mode.label());
            }
            "zed: cycle soft wrap" => {
                let wrap = self.zed_delta.cycle_soft_wrap(kiosk)?;
                self.status_message = format!("Soft wrap: {wrap:?}.");
            }
            "zed: cycle autosave" => {
                let mode = self.zed_delta.cycle_autosave(kiosk)?;
                self.status_message = format!("Autosave: {mode:?}.");
            }
            "zed: cycle format on save" => {
                let mode = self.zed_delta.cycle_format_on_save(kiosk)?;
                self.status_message = format!("Format on save: {mode:?}.");
            }
            "zed: cycle show whitespaces" => {
                let mode = self.zed_delta.cycle_show_whitespaces(kiosk)?;
                self.status_message = format!("Show whitespaces: {mode:?}.");
            }
            "zed: cycle cursor shape" => {
                let shape = self.zed_delta.cycle_cursor_shape(kiosk)?;
                self.status_message = format!("Cursor shape: {shape:?}.");
            }
            "zed: cycle line height" => {
                let lh = self.zed_delta.cycle_line_height(kiosk)?;
                self.status_message = format!("Line height: {lh:?}.");
            }
            "zed: toggle hard tabs" => {
                let on = self.zed_delta.toggle_hard_tabs(kiosk)?;
                self.status_message = if on {
                    "Hard tabs enabled.".to_owned()
                } else {
                    "Hard tabs disabled (spaces).".to_owned()
                };
            }
            "zed: toggle git gutter" => {
                let on = self.zed_delta.toggle_git_gutter(kiosk)?;
                self.status_message = if on {
                    "Git gutter enabled.".to_owned()
                } else {
                    "Git gutter disabled.".to_owned()
                };
            }
            "zed: toggle indent guides" => {
                let on = self.zed_delta.toggle_indent_guides(kiosk)?;
                self.status_message = if on {
                    "Indent guides enabled.".to_owned()
                } else {
                    "Indent guides disabled.".to_owned()
                };
            }
            "zed: toggle inlay hints" => {
                let on = self.zed_delta.toggle_inlay_hints(kiosk)?;
                self.status_message = if on {
                    "Inlay hints enabled.".to_owned()
                } else {
                    "Inlay hints disabled.".to_owned()
                };
            }
            "zed: zoom in" => {
                let _ = self.adjust_zed_font_size(1)?;
            }
            "zed: zoom out" => {
                let _ = self.adjust_zed_font_size(-1)?;
            }
            "zed: reset zoom" => {
                let _ = self.reset_zed_font_size()?;
            }
            "zed: import workspace config" => {
                let Some(root) = self.workspace.root.clone() else {
                    return Err(SurfaceError::Platform(
                        "no workspace directory configured".to_owned(),
                    ));
                };
                let count = self.zed_delta.load_workspace_zed_configs(&root);
                // Respect INV-SURF-02 and tighten-only merge: sync preset from effective
                // base_keymap (workspace configs never override user theme or base_keymap).
                self.apply_zed_base_keymap(self.zed_delta.settings.base_keymap);
                self.status_message = format!("Loaded {count} passive .zed config file(s).");
            }
            "task: spawn" => {
                let label = self.zed_delta.spawn_task(None, kiosk)?;
                self.launch_zed_task_in_terminal(&label);
            }
            "task: rerun" => {
                let label = self.zed_delta.rerun_last_task(kiosk)?;
                self.launch_zed_task_in_terminal(&label);
            }
            "debugger: start" => {
                let label = self.zed_delta.start_debug_config(None, kiosk)?;
                self.launch_zed_debugger_in_terminal(&label);
            }
            "editor: insert snippet" => {
                self.insert_zed_snippet_by_query(None)?;
            }
            "editor: inline assistant start" => {
                self.start_inline_assistant_with_prompt(None)?;
            }
            "editor: inline assistant regenerate" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some((prompt, start_byte, end_byte, next_gen)) =
                    self.zed_inline.draft().map(|d| {
                        (
                            d.prompt.clone(),
                            d.start_byte,
                            d.end_byte,
                            d.generation.saturating_add(1),
                        )
                    })
                else {
                    return Err(SurfaceError::Platform(
                        "no active inline assistant draft".to_owned(),
                    ));
                };
                let Some(doc) = self.workspace.active_doc.as_ref() else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                let selected = doc
                    .buffer
                    .slice_utf8(
                        srx_editor::ByteOffset(start_byte as u64)
                            ..srx_editor::ByteOffset(end_byte as u64),
                    )
                    .unwrap_or_default();
                let next_text = propose_inline_assistant_transform(&selected, &prompt, next_gen);
                self.zed_inline.regenerate(next_text, kiosk)?;
                self.mark_region_dirty(PartRegion::MainStage);
                self.status_message = format!("Inline Assistant regenerated (gen {next_gen}).");
            }
            "editor: inline assistant accept" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some(doc) = self.workspace.active_doc.as_mut() else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                doc.record_change("editor.inline_assistant", |doc| {
                    self.zed_inline.accept(&mut doc.buffer, kiosk)
                })?;
                let rel = doc.rel_path.clone();
                let ln = doc.cursor_line + 1;
                let author = UiDeltaAuthor::Agent {
                    model: "inline-assistant".to_owned(),
                    profile: self.oc.agent_profile.label().to_ascii_lowercase(),
                    acp_source: None,
                };
                let _ = self.zed_delta.record_edit_op(
                    author.clone(),
                    &rel,
                    ln,
                    ln,
                    0,
                    "Accepted Inline Assistant transform",
                    kiosk,
                );
                self.sync_delta_record_op(
                    &author,
                    &rel,
                    ln,
                    ln,
                    0,
                    "Accepted Inline Assistant transform",
                );
                self.workspace.sync_active_doc_into_map();
                self.refresh_active_code_lenses();
                self.status_message = "Accepted Inline Assistant draft.".to_owned();
            }
            "editor: inline assistant reject" => {
                self.zed_inline.reject();
                self.status_message = "Rejected Inline Assistant draft.".to_owned();
            }
            "prediction: accept next word" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some(doc) = self.workspace.active_doc.as_mut() else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(chunk) = doc.record_change("editor.accept_prediction_word", |doc| {
                    self.zed_prediction.accept_next_word(&mut doc.buffer, kiosk)
                })? {
                    let rel = doc.rel_path.clone();
                    let ln = doc.cursor_line + 1;
                    let _ = self.zed_collab.on_local_edit();
                    let author = UiDeltaAuthor::Agent {
                        model: "edit-prediction".to_owned(),
                        profile: self.oc.agent_profile.label().to_ascii_lowercase(),
                        acp_source: None,
                    };
                    let _ = self.zed_delta.record_edit_op(
                        author.clone(),
                        &rel,
                        ln,
                        ln,
                        0,
                        "Accepted Edit Prediction word",
                        kiosk,
                    );
                    self.sync_delta_record_op(
                        &author,
                        &rel,
                        ln,
                        ln,
                        0,
                        "Accepted Edit Prediction word",
                    );
                    self.workspace.sync_active_doc_into_map();
                    self.refresh_active_code_lenses();
                    self.status_message = format!("Accepted prediction word: {chunk}");
                } else {
                    self.status_message = "No active edit prediction word.".to_owned();
                }
            }
            "prediction: accept next line" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some(doc) = self.workspace.active_doc.as_mut() else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(chunk) = doc.record_change("editor.accept_prediction_line", |doc| {
                    self.zed_prediction.accept_next_line(&mut doc.buffer, kiosk)
                })? {
                    let line_delta = isize::try_from(chunk.matches('\n').count()).unwrap_or(0);
                    let rel = doc.rel_path.clone();
                    let ln = doc.cursor_line + 1;
                    let _ = self.zed_collab.on_local_edit();
                    let author = UiDeltaAuthor::Agent {
                        model: "edit-prediction".to_owned(),
                        profile: self.oc.agent_profile.label().to_ascii_lowercase(),
                        acp_source: None,
                    };
                    let _ = self.zed_delta.record_edit_op(
                        author.clone(),
                        &rel,
                        ln,
                        ln,
                        line_delta,
                        "Accepted Edit Prediction line",
                        kiosk,
                    );
                    self.sync_delta_record_op(
                        &author,
                        &rel,
                        ln,
                        ln,
                        line_delta,
                        "Accepted Edit Prediction line",
                    );
                    self.workspace.sync_active_doc_into_map();
                    self.refresh_active_code_lenses();
                    self.status_message = format!("Accepted prediction line ({} B).", chunk.len());
                } else {
                    self.status_message = "No active edit prediction line.".to_owned();
                }
            }
            "delta: fork worktree" => {
                let _ = self.fork_delta_worktree_named("branch-alt")?;
            }
            "delta: switch worktree" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let ids: Vec<String> = self.zed_delta.worktrees().keys().cloned().collect();
                if ids.is_empty() {
                    return Err(SurfaceError::Platform(
                        "no virtual worktrees available".to_owned(),
                    ));
                }
                let cur_idx = ids
                    .iter()
                    .position(|id| id == &self.zed_delta.active_worktree_id)
                    .unwrap_or(0);
                let next_id = ids[(cur_idx + 1) % ids.len()].clone();
                self.switch_delta_worktree_by_id(&next_id)?;
            }
            "delta: rewind worktree" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let cur_head = self
                    .zed_delta
                    .worktrees()
                    .get(&self.zed_delta.active_worktree_id)
                    .map_or(0, |wt| wt.head_op_id);
                let target_op_id = self
                    .zed_delta
                    .ops()
                    .iter()
                    .rev()
                    .find(|op| op.op_id < cur_head)
                    .map_or(0, |op| op.op_id);
                self.rewind_delta_worktree_to_op(target_op_id)?;
            }
            "delta: inspect blame" => {
                let Some((rel, ln)) = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| (d.rel_path.clone(), d.cursor_line + 1))
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(op) = self.zed_delta.agent_blame_at(&rel, ln) {
                    self.status_message = format!(
                        "Blame {rel}:{ln} -> {} ({}): {}",
                        op.author.short_label(),
                        op.change_id_hex,
                        op.summary
                    );
                } else {
                    #[cfg(unix)]
                    if let Some(sd) = self.shell.daemon_state_dir() {
                        let rel_bg = rel.clone();
                        self.status_message = format!("Checking Delta blame for {rel}:{ln}...");
                        let _ = self.dispatch_bg_ipc(move || {
                            let remote_op = crate::daemon::DesktopDaemonClient::new(sd)
                                .delta_blame(&srx_proto::DeltaBlameReq {
                                    file_path: rel_bg.clone(),
                                    line_1based: ln,
                                })
                                .ok()
                                .and_then(|resp| resp.op);
                            Box::new(move |view| {
                                if let Some(op) = remote_op {
                                    view.status_message = format!(
                                        "Blame {rel_bg}:{ln} -> {} ({}): {}",
                                        op.author_label, op.change_id_hex, op.summary
                                    );
                                } else {
                                    view.status_message =
                                        format!("No Delta provenance recorded for {rel_bg}:{ln}.");
                                }
                            })
                        });
                    } else {
                        self.status_message =
                            format!("No Delta provenance recorded for {rel}:{ln}.");
                    }
                    #[cfg(not(unix))]
                    {
                        self.status_message =
                            format!("No Delta provenance recorded for {rel}:{ln}.");
                    }
                }
            }
            "delta: add comment" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some((rel, ln)) = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| (d.rel_path.clone(), d.cursor_line + 1))
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                let custom = self.editor_line_buf.trim().to_owned();
                let body = if custom.is_empty() {
                    "Review note anchored to active line".to_owned()
                } else {
                    custom.clone()
                };
                let cid = self
                    .zed_delta
                    .add_comment(&rel, ln, "local-peer", &body, kiosk)?;
                if !custom.is_empty() {
                    self.editor_line_buf.clear();
                }
                #[cfg(unix)]
                if let Some(sd) = self.shell.daemon_state_dir() {
                    let op_id = self
                        .zed_delta
                        .agent_blame_at(&rel, ln)
                        .map_or(0, |op| op.op_id);
                    let thread_id = self.zed_delta.active_thread_id.clone();
                    let file_path = rel.clone();
                    let body_req = body.clone();
                    let _ = self.dispatch_bg_ipc(move || {
                        let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_comment(
                            &srx_proto::DeltaCommentReq {
                                action: "add".to_owned(),
                                comment_id: None,
                                thread_id,
                                file_path,
                                line_1based: ln,
                                op_id,
                                author: "local-peer".to_owned(),
                                body: body_req,
                                resolved: false,
                            },
                        );
                        Box::new(|_| {})
                    });
                }
                self.status_message = format!("Added review comment #{cid} at {rel}:{ln}.");
            }
            "delta: resolve comment" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let active_pos = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| (d.rel_path.as_str(), d.cursor_line + 1));
                let open = self.zed_delta.open_comments_for_active_thread();
                let target_id = active_pos
                    .and_then(|(rel, ln)| {
                        open.iter()
                            .find(|c| c.file_path == rel && c.line_1based == ln)
                            .map(|c| c.id)
                    })
                    .or_else(|| open.first().map(|c| c.id))
                    .ok_or_else(|| {
                        SurfaceError::Platform("no open review comment to resolve".to_owned())
                    })?;
                self.resolve_delta_comment_by_id(target_id)?;
            }
            "delta: reopen latest comment" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let active_pos = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| (d.rel_path.as_str(), d.cursor_line + 1));
                let resolved = self.zed_delta.resolved_comments_for_active_thread();
                let target_id = active_pos
                    .and_then(|(rel, ln)| {
                        resolved
                            .iter()
                            .rev()
                            .find(|c| c.file_path == rel && c.line_1based == ln)
                            .map(|c| c.id)
                    })
                    .or_else(|| resolved.last().map(|c| c.id))
                    .ok_or_else(|| {
                        SurfaceError::Platform("no resolved review comment to reopen".to_owned())
                    })?;
                self.reopen_delta_comment_by_id(target_id)?;
            }
            "delta: share thread link" => {
                let link = self
                    .zed_delta
                    .build_share_link("https://relay.local.sharbh", kiosk)?;
                #[cfg(unix)]
                if let Some(sd) = self.shell.daemon_state_dir() {
                    let thread_id = self.zed_delta.active_thread_id.clone();
                    let _ = self.dispatch_bg_ipc(move || {
                        let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_share(
                            &srx_proto::DeltaShareReq {
                                thread_id,
                                relay_url: "https://relay.local.sharbh".to_owned(),
                            },
                        );
                        Box::new(|_| {})
                    });
                }
                self.status_message = format!("Shared self-hosted thread: {link}");
            }
            "delta: toggle preview" => {
                let open = self.zed_delta.toggle_embedded_preview(None, kiosk)?;
                self.status_message = if open {
                    "Opened embedded Delta preview.".to_owned()
                } else {
                    "Closed embedded Delta preview.".to_owned()
                };
            }
            "zed: revoke trust" => {
                self.revoke_zed_workspace_trust()?;
            }
            "settings: import vscode" => {
                let summary = self.run_passive_vscode_import()?;
                self.status_message = format!(
                    "VS Code passive import: {} settings, {} keybindings ({} blocked).",
                    summary.settings_imported,
                    summary.keybindings_imported,
                    summary.blocked_security_keys.len()
                );
            }
            "view: toggle centered layout" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let next = !self.centered_layout_enabled;
                self.shell
                    .dispatch_ide_action(crate::ide::IdeAction::SetCenteredLayout {
                        enabled: next,
                        max_width_px: 1_040,
                    })?;
                self.centered_layout_enabled = next;
                self.status_message = format!(
                    "Centered layout {}.",
                    if next { "enabled" } else { "disabled" }
                );
            }
            "layout: save current" => {
                let _ = self.save_named_layout(None)?;
            }
            "layout: restore" => {
                let _ = self.restore_named_layout(None)?;
            }
            "layout: delete" => {
                let _ = self.delete_named_layout(None)?;
            }
            "editor: resolve conflict ours" => {
                let ok = self.resolve_first_active_conflict(srx_editor::MergeResolution::Ours)?;
                self.status_message = if ok {
                    "Resolved merge conflict using Ours.".to_owned()
                } else {
                    "No unresolved merge conflicts.".to_owned()
                };
            }
            "editor: resolve conflict theirs" => {
                let ok = self.resolve_first_active_conflict(srx_editor::MergeResolution::Theirs)?;
                self.status_message = if ok {
                    "Resolved merge conflict using Theirs.".to_owned()
                } else {
                    "No unresolved merge conflicts.".to_owned()
                };
            }
            "editor: resolve conflict both" => {
                let ok =
                    self.resolve_first_active_conflict(srx_editor::MergeResolution::BothOursFirst)?;
                self.status_message = if ok {
                    "Resolved merge conflict using Both.".to_owned()
                } else {
                    "No unresolved merge conflicts.".to_owned()
                };
            }
            "editor: next conflict" => {
                self.jump_to_merge_conflict(true)?;
            }
            "editor: prev conflict" => {
                self.jump_to_merge_conflict(false)?;
            }
            "editor: next git hunk" => {
                self.jump_to_git_hunk(true)?;
            }
            "editor: prev git hunk" => {
                self.jump_to_git_hunk(false)?;
            }
            "editor: revert git hunk" => {
                self.revert_git_hunk_at_cursor()?;
                self.inline_hunk_preview = None;
            }
            "editor: toggle hunk diff" => {
                let _ = self.toggle_inline_hunk_diff(None)?;
            }
            "history: record snapshot" => {
                let _ = self.record_local_history_snapshot(None)?;
            }
            "history: restore latest" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some((rel_path, current_text)) = self.workspace.active_doc.as_ref().map(|d| {
                    let text = d
                        .buffer
                        .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                        .unwrap_or_default();
                    (d.rel_path.clone(), text)
                }) else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                let target_id = self
                    .shell
                    .ide()
                    .buffers
                    .get(&rel_path)
                    .and_then(|b| {
                        let list = b.local_history.list();
                        list.iter()
                            .rev()
                            .find(|s| s.text != current_text)
                            .or_else(|| list.last())
                            .map(|s| s.id)
                    })
                    .ok_or_else(|| {
                        SurfaceError::Platform("no local history snapshots available".to_owned())
                    })?;
                self.restore_local_history_snapshot(target_id)?;
            }
            "diff: toggle multi-file" => {
                let _ = self.toggle_multi_file_diff_layout();
            }
            "timeline: refresh" => {
                let _ = self.refresh_active_file_timeline()?;
            }
            "scm: filter graph" => {
                let q = self.editor_line_buf.trim().to_owned();
                let _ = self.filter_scm_commit_graph(&q);
            }
            "lsp: start server" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some((rel_path, doc_text)) = self.workspace.active_doc.as_ref().map(|d| {
                    let full = d
                        .buffer
                        .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                        .unwrap_or_default();
                    (d.rel_path.clone(), full)
                }) else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                let (lang_id, cmd, args) = lsp_lang_and_command(&rel_path);
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(root) = self.workspace.root.clone()
                {
                    let root_str = root.display().to_string();
                    let uri = format!("file://{}/{rel_path}", root.display());
                    let start_req = srx_proto::LspStartReq {
                        language_id: lang_id.to_owned(),
                        command: cmd.to_owned(),
                        args: args.iter().map(|s| (*s).to_owned()).collect(),
                        workspace_root: root_str,
                    };
                    self.status_message = format!("Starting LSP server '{cmd}' ({lang_id})...");
                    let open_sync = LspSync {
                        language: lang_id.to_owned(),
                        rel: rel_path.clone(),
                        uri,
                        version: self.lsp_next_version(),
                        text: doc_text,
                    };
                    let open = std::sync::Arc::clone(&self.lsp_open_docs);
                    let clear_lang = lang_id.to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let client = DesktopDaemonClient::new(dir);
                        let res = client.lsp_start(&start_req);
                        if res.is_ok() {
                            // srx-index always spawns a fresh process for this language, so the new
                            // server knows nothing. Drop this language's open documents, then open
                            // the active one; both run here, in FIFO order with later syncs. A
                            // failed open leaves the file out of the set, so the next edit retries.
                            lsp_clear_language(&open, &clear_lang);
                            let _ =
                                lsp_send_syncs(&client, &open, std::slice::from_ref(&open_sync));
                        }
                        Box::new(move |view: &mut SharbhDesktopView| match res {
                            Ok(st) => {
                                view.active_lsp_languages.insert(st.language_id.clone());
                                view.lsp_code_actions_guard = None;
                                view.status_message = format!(
                                    "LSP '{}' ready (hover={}, def={}, comp={}, diag={}).",
                                    st.language_id,
                                    st.hover,
                                    st.definition,
                                    st.completion,
                                    st.pull_diagnostics
                                );
                            }
                            Err(err) => {
                                view.status_message = format!("LSP start failed: {err}");
                            }
                        })
                    });
                } else {
                    self.status_message = format!("LSP '{lang_id}' unavailable (daemon offline).");
                }
            }
            "lsp: hover" => {
                let Some((rel_path, line, col, ident)) =
                    self.workspace.active_doc.as_ref().map(|d| {
                        let line_txt = d.buffer.line_utf8(d.cursor_line as u64).unwrap_or_default();
                        let ident = active_ident_at_cursor(&line_txt, d.cursor_col);
                        (d.rel_path.clone(), d.cursor_line, d.cursor_col, ident)
                    })
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(root) = self.workspace.root.as_ref()
                {
                    let (lang_id, _, _) = lsp_lang_and_command(&rel_path);
                    let req = srx_proto::LspHoverReq {
                        language_id: lang_id.to_owned(),
                        uri: format!("file://{}/{rel_path}", root.display()),
                        pos: srx_proto::LspPosDto {
                            line: u32::try_from(line).unwrap_or(u32::MAX),
                            character: u32::try_from(col).unwrap_or(u32::MAX),
                        },
                    };
                    self.status_message = "Querying LSP hover...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let res = DesktopDaemonClient::new(dir).lsp_hover(&req);
                        Box::new(move |view| match res {
                            Ok(resp) => {
                                view.shell.ide_mut().lsp_overlay.hover_card =
                                    resp.contents_markdown.clone();
                                view.status_message = if resp.contents_markdown.is_some() {
                                    "LSP hover updated.".to_owned()
                                } else {
                                    "No LSP hover info at cursor.".to_owned()
                                };
                            }
                            Err(err) => {
                                view.status_message = format!("LSP hover failed: {err}");
                            }
                        })
                    });
                } else {
                    let card = if ident.is_empty() {
                        format!("{rel_path}:{}:{}", line + 1, col + 1)
                    } else {
                        format!("`{ident}` ({rel_path}:{})", line + 1)
                    };
                    self.shell.ide_mut().lsp_overlay.hover_card = Some(card.clone());
                    self.status_message = format!("Hover: {card}");
                }
            }
            "lsp: goto definition" => {
                let Some((rel_path, line, col, ident, full_text)) =
                    self.workspace.active_doc.as_ref().map(|d| {
                        let line_txt = d.buffer.line_utf8(d.cursor_line as u64).unwrap_or_default();
                        let ident = active_ident_at_cursor(&line_txt, d.cursor_col);
                        let full = d
                            .buffer
                            .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                            .unwrap_or_default();
                        (d.rel_path.clone(), d.cursor_line, d.cursor_col, ident, full)
                    })
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(root) = self.workspace.root.as_ref()
                {
                    let (lang_id, _, _) = lsp_lang_and_command(&rel_path);
                    let req = srx_proto::LspDefinitionReq {
                        language_id: lang_id.to_owned(),
                        uri: format!("file://{}/{rel_path}", root.display()),
                        pos: srx_proto::LspPosDto {
                            line: u32::try_from(line).unwrap_or(u32::MAX),
                            character: u32::try_from(col).unwrap_or(u32::MAX),
                        },
                    };
                    self.status_message = "Resolving LSP definition...".to_owned();
                    let ws_root_cb = root.clone();
                    let _ = self.dispatch_bg_ipc(move || {
                        let res = DesktopDaemonClient::new(dir).lsp_definition(&req);
                        Box::new(move |view| match res {
                            Ok(resp) => {
                                if let Some(loc) = resp.locations.first() {
                                    let Some(target_rel) =
                                        rel_path_from_workspace_file_uri(&ws_root_cb, &loc.uri)
                                    else {
                                        view.status_message =
                                            "Blocked definition outside workspace root.".to_owned();
                                        return;
                                    };
                                    let same_file = view
                                        .workspace
                                        .active_doc
                                        .as_ref()
                                        .is_some_and(|d| d.rel_path == target_rel);
                                    if !same_file
                                        && let Err(err) = view.open_workspace_file(&target_rel)
                                    {
                                        view.status_message =
                                            format!("Open definition target failed: {err}");
                                        return;
                                    }
                                    let target_line = loc.range.start.line as usize;
                                    if let Some(doc) = view.workspace.active_doc.as_mut() {
                                        doc.cursor_line = target_line;
                                        doc.cursor_col = loc.range.start.character as usize;
                                        doc.sync_cursor_state_from_line_col();
                                    }
                                    view.status_message = format!(
                                        "Jumped to definition {target_rel}:{}",
                                        target_line + 1
                                    );
                                } else {
                                    view.status_message = "No definition found.".to_owned();
                                }
                            }
                            Err(err) => {
                                view.status_message = format!("LSP definition failed: {err}");
                            }
                        })
                    });
                } else if !ident.is_empty()
                    && let Some(def_line) = find_local_definition_line(&full_text, &ident)
                {
                    if let Some(doc) = self.workspace.active_doc.as_mut() {
                        doc.cursor_line = def_line;
                        doc.cursor_col = 0;
                        doc.sync_cursor_state_from_line_col();
                    }
                    self.status_message =
                        format!("Jumped to '{ident}' definition at line {}.", def_line + 1);
                } else {
                    self.status_message = format!("No local definition found for '{ident}'.");
                }
            }
            "lsp: completion" => {
                let Some((rel_path, line, col, prefix, full_text)) =
                    self.workspace.active_doc.as_ref().map(|d| {
                        let line_txt = d.buffer.line_utf8(d.cursor_line as u64).unwrap_or_default();
                        let prefix = active_ident_at_cursor(&line_txt, d.cursor_col);
                        let full = d
                            .buffer
                            .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                            .unwrap_or_default();
                        (
                            d.rel_path.clone(),
                            d.cursor_line,
                            d.cursor_col,
                            prefix,
                            full,
                        )
                    })
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(root) = self.workspace.root.as_ref()
                {
                    let (lang_id, _, _) = lsp_lang_and_command(&rel_path);
                    let req = srx_proto::LspCompletionReq {
                        language_id: lang_id.to_owned(),
                        uri: format!("file://{}/{rel_path}", root.display()),
                        pos: srx_proto::LspPosDto {
                            line: u32::try_from(line).unwrap_or(u32::MAX),
                            character: u32::try_from(col).unwrap_or(u32::MAX),
                        },
                    };
                    self.status_message = "Querying LSP completions...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let res = DesktopDaemonClient::new(dir).lsp_completion(&req);
                        Box::new(move |view| match res {
                            Ok(resp) => {
                                let count = resp.items.len();
                                let items = resp
                                    .items
                                    .into_iter()
                                    .map(|it| crate::ide::LspOverlayCompletion {
                                        label: it.label,
                                        insert_text: it.insert_text,
                                        detail: it.detail,
                                    })
                                    .collect();
                                view.shell.ide_mut().lsp_overlay.set_completions(items);
                                view.status_message = format!("Loaded {count} LSP completion(s).");
                            }
                            Err(err) => {
                                view.status_message = format!("LSP completion failed: {err}");
                            }
                        })
                    });
                } else {
                    let items = collect_local_completions(&full_text, &prefix);
                    let count = items.len();
                    self.shell.ide_mut().lsp_overlay.set_completions(items);
                    self.status_message = format!("Loaded {count} local completion(s).");
                }
            }
            "lsp: diagnostics" => {
                let Some(rel_path) = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| d.rel_path.clone())
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(root) = self.workspace.root.as_ref()
                {
                    let (lang_id, _, _) = lsp_lang_and_command(&rel_path);
                    let diag_path = rel_path.clone();
                    let req = srx_proto::LspDiagnosticsReq {
                        language_id: lang_id.to_owned(),
                        uri: format!("file://{}/{rel_path}", root.display()),
                        previous_result_id: None,
                    };
                    self.status_message = "Pulling LSP diagnostics...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let res = DesktopDaemonClient::new(dir).lsp_diagnostics(&req);
                        Box::new(move |view| match res {
                            Ok(resp) => {
                                let count = resp.diagnostics.len();
                                let items = resp
                                    .diagnostics
                                    .into_iter()
                                    .map(|d| crate::ide::LspOverlayDiagnostic {
                                        path: diag_path.clone(),
                                        line: d.range.start.line,
                                        character: d.range.start.character,
                                        severity: d.severity,
                                        code: d.code,
                                        message: d.message,
                                    })
                                    .collect();
                                view.shell.ide_mut().lsp_overlay.set_diagnostics(items);
                                view.status_message = format!("Refreshed {count} diagnostic(s).");
                            }
                            Err(err) => {
                                view.status_message = format!("LSP diagnostics failed: {err}");
                            }
                        })
                    });
                } else {
                    let count = self.shell.ide().lsp_overlay.diagnostics.len();
                    self.status_message = format!("{count} diagnostic(s) cached (daemon offline).");
                }
            }
            "lsp: next diagnostic" => {
                self.jump_to_lsp_diagnostic(true)?;
            }
            "lsp: prev diagnostic" => {
                self.jump_to_lsp_diagnostic(false)?;
            }
            "lsp: code actions" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some((rel_path, line, col)) = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| (d.rel_path.clone(), d.cursor_line, d.cursor_col))
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(root) = self.workspace.root.clone()
                {
                    let (lang_id, _, _) = lsp_lang_and_command(&rel_path);
                    let pos = srx_proto::LspPosDto {
                        line: u32::try_from(line).unwrap_or(u32::MAX),
                        character: u32::try_from(col).unwrap_or(u32::MAX),
                    };
                    let req = srx_proto::LspCodeActionsReq {
                        language_id: lang_id.to_owned(),
                        uri: format!("file://{}/{rel_path}", root.display()),
                        range: srx_proto::LspRangeDto {
                            start: pos,
                            end: pos,
                        },
                    };
                    let syncs = self.lsp_build_syncs(lang_id, false);
                    let open = std::sync::Arc::clone(&self.lsp_open_docs);
                    self.status_message = "Querying LSP code actions...".to_owned();
                    let dispatched = self.dispatch_bg_ipc(move || {
                        let client = DesktopDaemonClient::new(dir);
                        // Send the full current text of every open document first, in FIFO order.
                        let snapshot = match lsp_run_syncs(&client, &open, syncs) {
                            Ok(snap) => snap,
                            Err(reason) => {
                                return Box::new(move |view: &mut SharbhDesktopView| {
                                    view.lsp_code_actions_guard = None;
                                    view.status_message =
                                        format!("LSP code actions skipped: {reason}");
                                });
                            }
                        };
                        let res = client.lsp_code_actions(&req);
                        Box::new(move |view: &mut SharbhDesktopView| match res {
                            Ok(resp) => {
                                let count = resp.actions.len();
                                view.shell.ide_mut().lsp_overlay.code_actions = resp
                                    .actions
                                    .into_iter()
                                    .map(|a| crate::ide::LspOverlayCodeAction {
                                        title: a.title,
                                        kind: a.kind,
                                        is_preferred: a.is_preferred,
                                        edits: a.edits,
                                    })
                                    .collect();
                                view.lsp_code_actions_guard = snapshot;
                                view.status_message = format!("Loaded {count} code action(s).");
                            }
                            Err(err) => {
                                view.lsp_code_actions_guard = None;
                                view.status_message = format!("LSP code actions failed: {err}");
                            }
                        })
                    });
                    if !dispatched {
                        self.status_message =
                            "LSP code actions not started: background queue is busy.".to_owned();
                    }
                } else {
                    let mut actions = Vec::new();
                    if let Some(doc) = self.workspace.active_doc.as_ref() {
                        let line_txt = doc.buffer.line_utf8(line as u64).unwrap_or_default();
                        let body = line_txt
                            .strip_suffix("\r\n")
                            .or_else(|| line_txt.strip_suffix('\n'))
                            .unwrap_or(&line_txt);
                        let trimmed = body.trim_end_matches([' ', '\t']);
                        if trimmed.len() < body.len() {
                            let start_u16 = trimmed.encode_utf16().count();
                            let end_u16 = body.encode_utf16().count();
                            actions.push(crate::ide::LspOverlayCodeAction {
                                title: "Trim trailing whitespace".to_owned(),
                                kind: Some("quickfix".to_owned()),
                                is_preferred: true,
                                edits: vec![srx_proto::LspFileEditsDto {
                                    uri: format!("file://{rel_path}"),
                                    edits: vec![srx_proto::LspTextEditDto {
                                        range: srx_proto::LspRangeDto {
                                            start: srx_proto::LspPosDto {
                                                line: u32::try_from(line).unwrap_or(u32::MAX),
                                                character: u32::try_from(start_u16)
                                                    .unwrap_or(u32::MAX),
                                            },
                                            end: srx_proto::LspPosDto {
                                                line: u32::try_from(line).unwrap_or(u32::MAX),
                                                character: u32::try_from(end_u16)
                                                    .unwrap_or(u32::MAX),
                                            },
                                        },
                                        new_text: String::new(),
                                    }],
                                }],
                            });
                        }
                    }
                    let count = actions.len();
                    self.shell.ide_mut().lsp_overlay.code_actions = actions;
                    self.lsp_code_actions_guard = None;
                    self.status_message = format!("Loaded {count} local code action(s).");
                }
            }
            "lsp: apply code action" => {
                let idx = self
                    .shell
                    .ide()
                    .lsp_overlay
                    .code_actions
                    .iter()
                    .position(|a| a.is_preferred)
                    .unwrap_or(0);
                let _ = self.apply_lsp_code_action(idx)?;
            }
            "lsp: apply rename" => {
                let _ = self.apply_lsp_rename_preview()?;
            }
            "lsp: document symbols" => {
                let Some((rel_path, full_text)) = self.workspace.active_doc.as_ref().map(|d| {
                    let full = d
                        .buffer
                        .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                        .unwrap_or_default();
                    (d.rel_path.clone(), full)
                }) else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(root) = self.workspace.root.as_ref()
                {
                    let (lang_id, _, _) = lsp_lang_and_command(&rel_path);
                    let sym_path = rel_path.clone();
                    let req = srx_proto::LspDocSymbolsReq {
                        language_id: lang_id.to_owned(),
                        uri: format!("file://{}/{rel_path}", root.display()),
                    };
                    self.status_message = "Querying LSP document symbols...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let res = DesktopDaemonClient::new(dir).lsp_doc_symbols(&req);
                        Box::new(move |view| match res {
                            Ok(resp) => {
                                let count = resp.symbols.len();
                                view.shell.ide_mut().lsp_overlay.doc_symbols = resp
                                    .symbols
                                    .into_iter()
                                    .map(|s| crate::ide::LspOverlaySymbol {
                                        name: s.name,
                                        kind: s.kind,
                                        path: sym_path.clone(),
                                        line: s.line,
                                    })
                                    .collect();
                                view.status_message = format!("Loaded {count} document symbol(s).");
                            }
                            Err(err) => {
                                view.status_message = format!("LSP document symbols failed: {err}");
                            }
                        })
                    });
                } else {
                    let syms = collect_local_symbols(&rel_path, &full_text);
                    let count = syms.len();
                    self.shell.ide_mut().lsp_overlay.doc_symbols = syms;
                    self.status_message = format!("Loaded {count} local document symbol(s).");
                }
            }
            "lsp: workspace symbols" => {
                let query = self.editor_line_buf.trim().to_owned();
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(root) = self.workspace.root.as_ref()
                {
                    let lang_id = self
                        .workspace
                        .active_doc
                        .as_ref()
                        .map(|d| lsp_lang_and_command(&d.rel_path).0.to_owned())
                        .unwrap_or_else(|| "rust".to_owned());
                    let req = srx_proto::LspWorkspaceSymbolsReq {
                        language_id: lang_id,
                        query: query.clone(),
                    };
                    let ws_root_cb = root.clone();
                    self.status_message = "Querying LSP workspace symbols...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let res = DesktopDaemonClient::new(dir).lsp_workspace_symbols(&req);
                        Box::new(move |view| match res {
                            Ok(resp) => {
                                let syms: Vec<crate::ide::LspOverlaySymbol> = resp
                                    .symbols
                                    .into_iter()
                                    .filter_map(|s| {
                                        let rel =
                                            rel_path_from_workspace_file_uri(&ws_root_cb, &s.uri)?;
                                        Some(crate::ide::LspOverlaySymbol {
                                            name: s.name,
                                            kind: s.kind,
                                            path: rel,
                                            line: s.line,
                                        })
                                    })
                                    .take(crate::ide::MAX_LSP_OVERLAY_ITEMS)
                                    .collect();
                                let count = syms.len();
                                let overlay = &mut view.shell.ide_mut().lsp_overlay;
                                overlay.workspace_symbols = syms.clone();
                                overlay.doc_symbols = syms;
                                view.outline_visible = true;
                                view.status_message =
                                    format!("Loaded {count} workspace symbol(s).");
                            }
                            Err(err) => {
                                view.status_message =
                                    format!("LSP workspace symbols failed: {err}");
                            }
                        })
                    });
                } else {
                    let syms = collect_offline_workspace_symbols(&self.workspace, &query);
                    let count = syms.len();
                    let overlay = &mut self.shell.ide_mut().lsp_overlay;
                    overlay.workspace_symbols = syms.clone();
                    overlay.doc_symbols = syms;
                    self.outline_visible = true;
                    self.status_message = format!("Loaded {count} local workspace symbol(s).");
                }
            }
            "lsp: call hierarchy" => {
                let ident = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| {
                        let line_txt = d.buffer.line_utf8(d.cursor_line as u64).unwrap_or_default();
                        active_ident_at_cursor(&line_txt, d.cursor_col)
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| self.editor_line_buf.trim().to_owned());
                if ident.is_empty() {
                    return Err(SurfaceError::Platform(
                        "no symbol at cursor for call hierarchy".to_owned(),
                    ));
                }
                let nodes = collect_call_hierarchy(&self.workspace, &ident);
                let count = nodes.len();
                let doc_syms: Vec<crate::ide::LspOverlaySymbol> = nodes
                    .iter()
                    .map(|n| crate::ide::LspOverlaySymbol {
                        name: n.name.clone(),
                        kind: n.detail.clone().unwrap_or_else(|| "call".to_owned()),
                        path: n.path.clone(),
                        line: n.line,
                    })
                    .collect();
                let overlay = &mut self.shell.ide_mut().lsp_overlay;
                overlay.call_hierarchy = nodes;
                overlay.doc_symbols = doc_syms;
                self.outline_visible = true;
                self.status_message =
                    format!("Loaded {count} call hierarchy node(s) for '{ident}'.");
            }
            "lsp: type hierarchy" => {
                let ident = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| {
                        let line_txt = d.buffer.line_utf8(d.cursor_line as u64).unwrap_or_default();
                        active_ident_at_cursor(&line_txt, d.cursor_col)
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| self.editor_line_buf.trim().to_owned());
                if ident.is_empty() {
                    return Err(SurfaceError::Platform(
                        "no symbol at cursor for type hierarchy".to_owned(),
                    ));
                }
                let nodes = collect_type_hierarchy(&self.workspace, &ident);
                let count = nodes.len();
                let doc_syms: Vec<crate::ide::LspOverlaySymbol> = nodes
                    .iter()
                    .map(|n| crate::ide::LspOverlaySymbol {
                        name: n.name.clone(),
                        kind: n.detail.clone().unwrap_or_else(|| "type".to_owned()),
                        path: n.path.clone(),
                        line: n.line,
                    })
                    .collect();
                let overlay = &mut self.shell.ide_mut().lsp_overlay;
                overlay.type_hierarchy = nodes;
                overlay.doc_symbols = doc_syms;
                self.outline_visible = true;
                self.status_message =
                    format!("Loaded {count} type hierarchy node(s) for '{ident}'.");
            }
            "lsp: format document" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some((rel_path, full_text)) = self.workspace.active_doc.as_ref().map(|d| {
                    let full = d
                        .buffer
                        .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                        .unwrap_or_default();
                    (d.rel_path.clone(), full)
                }) else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(root) = self.workspace.root.as_ref()
                {
                    let (lang_id, _, _) = lsp_lang_and_command(&rel_path);
                    let req = srx_proto::LspFormatReq {
                        language_id: lang_id.to_owned(),
                        uri: format!("file://{}/{rel_path}", root.display()),
                        tab_size: u32::try_from(self.zed_delta.settings.tab_size)
                            .unwrap_or(4)
                            .max(1),
                        insert_spaces: true,
                    };
                    let syncs = self.lsp_build_syncs(lang_id, true);
                    let open = std::sync::Arc::clone(&self.lsp_open_docs);
                    self.status_message = "Formatting document via LSP...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let client = DesktopDaemonClient::new(dir);
                        // Send the current buffer text first, in FIFO order, so the server formats
                        // what the user sees (paste and newline edits emit no didChange of their own).
                        let snapshot = match lsp_run_syncs(&client, &open, syncs) {
                            Ok(snap) => snap,
                            Err(reason) => {
                                return Box::new(move |view: &mut SharbhDesktopView| {
                                    view.status_message =
                                        format!("Skipped LSP formatting: {reason}");
                                });
                            }
                        };
                        let res = client.lsp_format(&req);
                        Box::new(move |view: &mut SharbhDesktopView| match res {
                            Ok(resp) => {
                                // Drop a reply whose positions no longer match the live buffer.
                                if snapshot
                                    .as_ref()
                                    .is_some_and(|s| !view.lsp_active_doc_matches(s))
                                {
                                    view.status_message =
                                        "Skipped LSP formatting: document changed since the request."
                                            .to_owned();
                                    return;
                                }
                                let applied = view
                                    .workspace
                                    .active_doc
                                    .as_mut()
                                    .map_or(0, |doc| apply_lsp_text_edits(doc, &resp.edits));
                                if applied > 0 {
                                    view.workspace.sync_active_doc_into_map();
                                    view.lsp_sync_active_doc();
                                    view.status_message =
                                        format!("Applied {applied} LSP formatting edit(s).");
                                } else {
                                    view.status_message = "Document already formatted.".to_owned();
                                }
                            }
                            Err(err) => {
                                view.status_message = format!("LSP format failed: {err}");
                            }
                        })
                    });
                } else {
                    let formatted = trim_trailing_whitespace(&full_text);
                    if formatted != full_text {
                        if let Some(doc) = self.workspace.active_doc.as_mut() {
                            let edit = srx_editor::TextEdit {
                                range: srx_editor::ByteOffset(0)..doc.buffer.len_bytes(),
                                replacement: formatted,
                            };
                            doc.record_change("editor.format", |doc| {
                                let _ = doc.buffer.apply_batch(doc.buffer.rev(), &[edit]);
                            });
                        }
                        self.status_message =
                            "Formatted document (trimmed trailing whitespace).".to_owned();
                    } else {
                        self.status_message = "Document already formatted.".to_owned();
                    }
                }
            }
            "lsp: references" => {
                let Some((rel_path, line, col, ident, full_text)) =
                    self.workspace.active_doc.as_ref().map(|d| {
                        let line_txt = d.buffer.line_utf8(d.cursor_line as u64).unwrap_or_default();
                        let ident = active_ident_at_cursor(&line_txt, d.cursor_col);
                        let full = d
                            .buffer
                            .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                            .unwrap_or_default();
                        (d.rel_path.clone(), d.cursor_line, d.cursor_col, ident, full)
                    })
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(root) = self.workspace.root.as_ref()
                {
                    let (lang_id, _, _) = lsp_lang_and_command(&rel_path);
                    let req = srx_proto::LspReferencesReq {
                        language_id: lang_id.to_owned(),
                        uri: format!("file://{}/{rel_path}", root.display()),
                        pos: srx_proto::LspPosDto {
                            line: u32::try_from(line).unwrap_or(u32::MAX),
                            character: u32::try_from(col).unwrap_or(u32::MAX),
                        },
                        include_declaration: true,
                    };
                    let ws_root_cb = root.clone();
                    let sym_name = if ident.is_empty() {
                        "reference".to_owned()
                    } else {
                        ident
                    };
                    self.status_message = "Finding LSP references...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let res = DesktopDaemonClient::new(dir).lsp_references(&req);
                        Box::new(move |view| match res {
                            Ok(resp) => {
                                let refs: Vec<crate::ide::LspOverlaySymbol> = resp
                                    .locations
                                    .into_iter()
                                    .filter_map(|loc| {
                                        let rel = rel_path_from_workspace_file_uri(
                                            &ws_root_cb,
                                            &loc.uri,
                                        )?;
                                        Some(crate::ide::LspOverlaySymbol {
                                            name: sym_name.clone(),
                                            kind: "reference".to_owned(),
                                            path: rel,
                                            line: loc.range.start.line,
                                        })
                                    })
                                    .collect();
                                let count = refs.len();
                                view.shell.ide_mut().lsp_overlay.doc_symbols = refs;
                                view.status_message = format!("Found {count} LSP reference(s).");
                            }
                            Err(err) => {
                                view.status_message = format!("LSP references failed: {err}");
                            }
                        })
                    });
                } else {
                    let refs = collect_local_references(&rel_path, &full_text, &ident);
                    let count = refs.len();
                    self.shell.ide_mut().lsp_overlay.doc_symbols = refs;
                    self.status_message = format!("Found {count} local reference(s).");
                }
            }
            "lsp: rename" => {
                self.run_lsp_rename(None, kiosk)?;
            }
            "lsp: signature help" => {
                let Some((rel_path, line, col, full_text)) =
                    self.workspace.active_doc.as_ref().map(|d| {
                        let full = d
                            .buffer
                            .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                            .unwrap_or_default();
                        (d.rel_path.clone(), d.cursor_line, d.cursor_col, full)
                    })
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(root) = self.workspace.root.as_ref()
                {
                    let (lang_id, _, _) = lsp_lang_and_command(&rel_path);
                    let req = srx_proto::LspSignatureHelpReq {
                        language_id: lang_id.to_owned(),
                        uri: format!("file://{}/{rel_path}", root.display()),
                        pos: srx_proto::LspPosDto {
                            line: u32::try_from(line).unwrap_or(u32::MAX),
                            character: u32::try_from(col).unwrap_or(u32::MAX),
                        },
                    };
                    self.status_message = "Querying LSP signature help...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let res = DesktopDaemonClient::new(dir).lsp_signature_help(&req);
                        Box::new(move |view| match res {
                            Ok(resp) => {
                                let active_idx = resp.active_signature.unwrap_or(0) as usize;
                                let label = resp
                                    .signatures
                                    .get(active_idx)
                                    .or_else(|| resp.signatures.first())
                                    .map(|s| s.label.clone());
                                view.shell.ide_mut().lsp_overlay.signature_help = label.clone();
                                view.status_message = match label {
                                    Some(lbl) => format!("Signature: {lbl}"),
                                    None => "No signature help available.".to_owned(),
                                };
                            }
                            Err(err) => {
                                view.status_message = format!("LSP signature help failed: {err}");
                            }
                        })
                    });
                } else {
                    let sig = infer_local_signature_help(&full_text, line, col);
                    self.shell.ide_mut().lsp_overlay.signature_help = sig.clone();
                    self.status_message = match sig {
                        Some(lbl) => format!("Signature: {lbl}"),
                        None => "No local signature help available.".to_owned(),
                    };
                }
            }
            "lsp: inlay hints" => {
                let Some((rel_path, line_count, full_text)) =
                    self.workspace.active_doc.as_ref().map(|d| {
                        let full = d
                            .buffer
                            .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                            .unwrap_or_default();
                        (d.rel_path.clone(), full.lines().count(), full)
                    })
                else {
                    return Err(SurfaceError::Platform(
                        "no active editor document".to_owned(),
                    ));
                };
                if let Some(dir) = self.shell.daemon_state_dir()
                    && let Some(root) = self.workspace.root.as_ref()
                {
                    let (lang_id, _, _) = lsp_lang_and_command(&rel_path);
                    let req = srx_proto::LspInlayHintsReq {
                        language_id: lang_id.to_owned(),
                        uri: format!("file://{}/{rel_path}", root.display()),
                        range: srx_proto::LspRangeDto {
                            start: srx_proto::LspPosDto {
                                line: 0,
                                character: 0,
                            },
                            end: srx_proto::LspPosDto {
                                line: u32::try_from(line_count).unwrap_or(u32::MAX),
                                character: 0,
                            },
                        },
                    };
                    self.status_message = "Loading LSP inlay hints...".to_owned();
                    let _ = self.dispatch_bg_ipc(move || {
                        let res = DesktopDaemonClient::new(dir).lsp_inlay_hints(&req);
                        Box::new(move |view| match res {
                            Ok(resp) => {
                                let count = resp.hints.len();
                                let items = resp
                                    .hints
                                    .into_iter()
                                    .map(|h| crate::ide::LspOverlayInlayHint {
                                        line: h.position.line,
                                        character: h.position.character,
                                        label: h.label,
                                    })
                                    .collect();
                                view.shell.ide_mut().lsp_overlay.set_inlay_hints(items);
                                view.status_message = format!("Loaded {count} LSP inlay hint(s).");
                            }
                            Err(err) => {
                                view.status_message = format!("LSP inlay hints failed: {err}");
                            }
                        })
                    });
                } else {
                    let items = collect_local_inlay_hints(&full_text);
                    let count = items.len();
                    self.shell.ide_mut().lsp_overlay.set_inlay_hints(items);
                    self.status_message = format!("Loaded {count} local inlay hint(s).");
                }
            }
            "lsp: accept completion" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let Some(item) = self.shell.ide_mut().lsp_overlay.accept_completion() else {
                    self.status_message = "No LSP completion active.".to_owned();
                    return Ok(());
                };
                let label = item.label.clone();
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    let line_idx = doc.cursor_line as u64;
                    if let Some(line_range) = doc.buffer.line_byte_range(line_idx) {
                        let line_txt = doc
                            .buffer
                            .slice_utf8(line_range.clone())
                            .unwrap_or_default();
                        let stripped = line_txt
                            .strip_suffix("\r\n")
                            .or_else(|| line_txt.strip_suffix('\n'))
                            .unwrap_or(&line_txt);
                        let chars: Vec<(usize, char)> = stripped.char_indices().collect();
                        let cursor_char = doc.cursor_col.min(chars.len());
                        let mut start_char = cursor_char;
                        while start_char > 0 {
                            let c = chars[start_char - 1].1;
                            if c.is_ascii_alphanumeric() || c == '_' {
                                start_char -= 1;
                            } else {
                                break;
                            }
                        }
                        let start_rel = chars
                            .get(start_char)
                            .map(|(b, _)| *b)
                            .unwrap_or(stripped.len());
                        let end_rel = chars
                            .get(cursor_char)
                            .map(|(b, _)| *b)
                            .unwrap_or(stripped.len());
                        let start_byte = srx_editor::ByteOffset(
                            line_range.start.0.saturating_add(start_rel as u64),
                        );
                        let end_byte = srx_editor::ByteOffset(
                            line_range.start.0.saturating_add(end_rel as u64),
                        );
                        let edit = srx_editor::TextEdit {
                            range: start_byte..end_byte,
                            replacement: item.insert_text.clone(),
                        };
                        doc.record_change("editor.accept_completion", |doc| {
                            if doc.buffer.apply_batch(doc.buffer.rev(), &[edit]).is_ok() {
                                doc.cursor_col = start_char + item.insert_text.chars().count();
                                doc.sync_cursor_state_from_line_col();
                            }
                        });
                    }
                    self.workspace.sync_active_doc_into_map();
                    self.lsp_sync_active_doc();
                }
                self.status_message = format!("Accepted completion '{label}'.");
            }
            "lsp: dismiss popups" => {
                let overlay = &mut self.shell.ide_mut().lsp_overlay;
                overlay.dismiss_popups();
                overlay.call_hierarchy.clear();
                overlay.type_hierarchy.clear();
                self.status_message = "Dismissed LSP popups.".to_owned();
            }
            "preview: pdf next page" => {
                let cur = self.shell.subsystems().pdf_viewer.current_page;
                let max = self.shell.subsystems().pdf_viewer.total_pages.max(1);
                let next = cur.saturating_add(1).min(max);
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::PdfGotoPage { page: next },
                )?;
                if let Some(rel_path) = self.shell.subsystems().pdf_viewer.path.clone() {
                    let _ = self.render_workspace_media_page_async(
                        "",
                        rel_path,
                        768,
                        768,
                        next.saturating_sub(1) as usize,
                    );
                }
                self.status_message = format!("PDF page {next}/{max}.");
            }
            "preview: pdf prev page" => {
                let cur = self.shell.subsystems().pdf_viewer.current_page;
                let prev = cur.saturating_sub(1).max(1);
                self.shell.dispatch_subsystem_action(
                    crate::subsystems::SubsystemAction::PdfGotoPage { page: prev },
                )?;
                if let Some(rel_path) = self.shell.subsystems().pdf_viewer.path.clone() {
                    let _ = self.render_workspace_media_page_async(
                        "",
                        rel_path,
                        768,
                        768,
                        prev.saturating_sub(1) as usize,
                    );
                }
                self.status_message = format!("PDF page {prev}.");
            }
            "preview: pdf zoom in" => {
                let cur = self.shell.subsystems().pdf_viewer.zoom_pct;
                let next = self
                    .shell
                    .subsystems_mut()
                    .pdf_viewer
                    .set_zoom(cur.saturating_add(25));
                self.status_message = format!("PDF zoom {next}%.");
            }
            "preview: pdf zoom out" => {
                let cur = self.shell.subsystems().pdf_viewer.zoom_pct;
                let next = self
                    .shell
                    .subsystems_mut()
                    .pdf_viewer
                    .set_zoom(cur.saturating_sub(25));
                self.status_message = format!("PDF zoom {next}%.");
            }
            "preview: pdf reset zoom" => {
                let next = self.shell.subsystems_mut().pdf_viewer.set_zoom(100);
                self.status_message = format!("PDF zoom {next}%.");
            }
            "preview: media next" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let next = self
                    .shell
                    .subsystems_mut()
                    .media_carousel
                    .advance()
                    .map(|i| i.label.clone());
                self.status_message = match next {
                    Some(lbl) => format!("Media: {lbl}."),
                    None => "Media carousel empty.".to_owned(),
                };
            }
            "preview: media prev" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let prev = self
                    .shell
                    .subsystems_mut()
                    .media_carousel
                    .retreat()
                    .map(|i| i.label.clone());
                self.status_message = match prev {
                    Some(lbl) => format!("Media: {lbl}."),
                    None => "Media carousel empty.".to_owned(),
                };
            }
            "preview: toggle markdown sync" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                let md = &mut self.shell.subsystems_mut().markdown_sync;
                md.enabled = !md.enabled;
                self.status_message = format!(
                    "Markdown scroll sync {}.",
                    if md.enabled { "enabled" } else { "disabled" }
                );
            }
            "orca: new cow worktree" => {
                self.create_quick_worktree_cow()?;
            }
            "orca: check inbox" => {
                if let Some(run_id) = self.selected_run.clone() {
                    let _ = self.check_orca_mailbox(run_id, "@all".to_owned(), false)?;
                } else {
                    self.status_message = "Select a run to check its Orca inbox.".to_owned();
                }
            }
            "orca: preview orca.yaml" => {
                if let Some(root) = self.workspace.root.clone() {
                    let orca_path = root.join("orca.yaml");
                    if let Err(err) = std::fs::symlink_metadata(&orca_path) {
                        if err.kind() == std::io::ErrorKind::NotFound {
                            self.status_message =
                                "No orca.yaml found in workspace root.".to_owned();
                            return Ok(());
                        }
                        return Err(SurfaceError::Platform(format!(
                            "cannot inspect 'orca.yaml': {err}"
                        )));
                    }
                    let bytes = crate::workspace::read_capped_regular_file(
                        &orca_path,
                        65_536,
                        "orca.yaml",
                    )?;
                    let raw = String::from_utf8(bytes).map_err(|_| {
                        SurfaceError::Platform("orca.yaml is not valid UTF-8".to_owned())
                    })?;
                    let _ = self
                        .preview_orca_yaml_import(&raw)
                        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
                } else {
                    self.status_message = "Open a workspace to preview orca.yaml.".to_owned();
                }
            }
            "orca: start run" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                self.open_tool(srx_kit::ToolId::BackgroundTasks)?;
                let _ = self.start_run(None)?;
            }
            "orca: send mailbox" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                self.open_tool(srx_kit::ToolId::BackgroundTasks)?;
                self.orca_open_mailbox_composer()?;
            }
            "orca: create task" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                self.open_tool(srx_kit::ToolId::BackgroundTasks)?;
                self.orca_open_task_composer()?;
            }
            "orca: create gate" => {
                if kiosk {
                    return Err(SurfaceError::TvKioskReadOnly);
                }
                self.open_tool(srx_kit::ToolId::BackgroundTasks)?;
                self.orca_open_gate_composer()?;
            }
            _ => {
                if let Some(rule_id) = action_id.strip_prefix("rules: inspect ") {
                    self.dispatch_frontier_rule_action("inspect", Some(rule_id), kiosk)?;
                } else if let Some(rule_id) = action_id.strip_prefix("rules: promote ") {
                    self.dispatch_frontier_rule_action("promote", Some(rule_id), kiosk)?;
                } else if let Some(rule_id) = action_id.strip_prefix("rules: quarantine ") {
                    self.dispatch_frontier_rule_action("quarantine", Some(rule_id), kiosk)?;
                } else if let Some(query) = action_id.strip_prefix("editor: insert snippet:") {
                    self.insert_zed_snippet_by_query(Some(query.trim()))?;
                } else if let Some(name) = action_id.strip_prefix("layout: save:") {
                    let _ = self.save_named_layout(Some(name.trim()))?;
                } else if let Some(name) = action_id.strip_prefix("layout: restore:") {
                    let _ = self.restore_named_layout(Some(name.trim()))?;
                } else if let Some(name) = action_id.strip_prefix("layout: delete:") {
                    let _ = self.delete_named_layout(Some(name.trim()))?;
                } else if let Some(expr) = action_id.strip_prefix("debug: remove watch:") {
                    self.remove_dap_watch(expr.trim())?;
                } else if let Some(raw_id) = action_id.strip_prefix("debug: remove breakpoint:") {
                    let id = raw_id.trim().parse::<u64>().map_err(|_| {
                        SurfaceError::Platform(format!("invalid breakpoint id: {raw_id}"))
                    })?;
                    self.remove_dap_breakpoint(id)?;
                } else if let Some(raw_id) = action_id.strip_prefix("debug: jump breakpoint:") {
                    let id = raw_id.trim().parse::<u64>().map_err(|_| {
                        SurfaceError::Platform(format!("invalid breakpoint id: {raw_id}"))
                    })?;
                    self.jump_to_dap_breakpoint(id)?;
                } else if let Some(test_id) = action_id.strip_prefix("tests: run:") {
                    self.run_test_case_by_id(test_id.trim())?;
                } else if let Some(test_id) = action_id.strip_prefix("tests: jump:") {
                    self.jump_to_test_case(test_id.trim())?;
                } else if let Some(query) = action_id.strip_prefix("tests: filter:") {
                    self.set_test_filter_query(query.trim());
                } else if let Some(query) = action_id.strip_prefix("tests: run filter:") {
                    let _ = self.run_filtered_tests(query.trim())?;
                } else if let Some(spec) = action_id.strip_prefix("remote: connect:") {
                    let _ = self.connect_remote_target(spec.trim())?;
                } else if let Some(id) = action_id.strip_prefix("remote: disconnect:") {
                    self.disconnect_remote_session(id.trim())?;
                } else if let Some(id) = action_id.strip_prefix("remote: remove:") {
                    self.remove_remote_session(id.trim())?;
                } else if let Some(rest) = action_id.strip_prefix("remote: forward:") {
                    let Some((id, port_str)) = rest.trim().rsplit_once(':') else {
                        return Err(SurfaceError::Platform(format!(
                            "expected remote: forward:<id>:<port>, got '{rest}'"
                        )));
                    };
                    let port: u16 = port_str.trim().parse().map_err(|_| {
                        SurfaceError::Platform(format!("invalid port '{port_str}'"))
                    })?;
                    self.forward_remote_port(id.trim(), port)?;
                } else if let Some(rest) = action_id.strip_prefix("remote: unforward:") {
                    let Some((id, port_str)) = rest.trim().rsplit_once(':') else {
                        return Err(SurfaceError::Platform(format!(
                            "expected remote: unforward:<id>:<port>, got '{rest}'"
                        )));
                    };
                    let port: u16 = port_str.trim().parse().map_err(|_| {
                        SurfaceError::Platform(format!("invalid port '{port_str}'"))
                    })?;
                    self.unforward_remote_port(id.trim(), port)?;
                } else if let Some(spec) = action_id.strip_prefix("extensions: install:") {
                    let _ = self.install_wasi_extension_spec(spec.trim())?;
                } else if let Some(id) = action_id.strip_prefix("extensions: toggle:") {
                    let _ = self.toggle_wasi_extension_by_id(id.trim())?;
                } else if let Some(id) = action_id.strip_prefix("extensions: uninstall:") {
                    self.uninstall_wasi_extension_by_id(id.trim())?;
                } else if let Some(url) = action_id.strip_prefix("collab: set relay:") {
                    self.set_collab_relay_url(url.trim())?;
                } else if let Some(name) = action_id.strip_prefix("collab: create channel:") {
                    let _ = self.create_collab_channel_by_name(name.trim())?;
                } else if let Some(id) = action_id.strip_prefix("collab: select channel:") {
                    self.zed_collab.select_channel(id.trim())?;
                    self.status_message = format!("Switched collab channel to '{}'.", id.trim());
                } else if let Some(id) = action_id.strip_prefix("collab: delete channel:") {
                    self.delete_collab_channel_by_id(id.trim())?;
                } else if let Some(id) = action_id.strip_prefix("collab: remove peer:") {
                    self.remove_collab_peer_by_id(id.trim())?;
                } else if let Some(id) = action_id.strip_prefix("collab: follow:") {
                    self.follow_and_jump_to_peer(id.trim())?;
                } else if let Some(name) = action_id.strip_prefix("delta: fork:") {
                    let _ = self.fork_delta_worktree_named(name.trim())?;
                } else if let Some(id) = action_id.strip_prefix("delta: switch:") {
                    self.switch_delta_worktree_by_id(id.trim())?;
                } else if let Some(id) = action_id.strip_prefix("delta: delete worktree:") {
                    self.delete_delta_worktree_by_id(id.trim())?;
                } else if let Some(raw_op) = action_id.strip_prefix("delta: rewind:") {
                    let op_id = raw_op.trim().parse::<u64>().map_err(|_| {
                        SurfaceError::Platform(format!(
                            "invalid delta rewind op id: {}",
                            raw_op.trim()
                        ))
                    })?;
                    self.rewind_delta_worktree_to_op(op_id)?;
                } else if let Some(raw_cid) = action_id.strip_prefix("delta: resolve:") {
                    let cid = raw_cid.trim().parse::<u64>().map_err(|_| {
                        SurfaceError::Platform(format!(
                            "invalid delta comment id: {}",
                            raw_cid.trim()
                        ))
                    })?;
                    self.resolve_delta_comment_by_id(cid)?;
                } else if let Some(raw_cid) = action_id.strip_prefix("delta: reopen:") {
                    let cid = raw_cid.trim().parse::<u64>().map_err(|_| {
                        SurfaceError::Platform(format!(
                            "invalid delta comment id: {}",
                            raw_cid.trim()
                        ))
                    })?;
                    self.reopen_delta_comment_by_id(cid)?;
                } else if let Some(raw) = action_id.strip_prefix("agent: set profile:") {
                    let _ = self.set_zed_agent_profile_by_name(raw.trim())?;
                } else if let Some(raw) = action_id.strip_prefix("agent: note:") {
                    let _ = self.append_zed_agent_note(raw.trim())?;
                } else if let Some(raw) = action_id.strip_prefix("editor: inline assistant:") {
                    self.start_inline_assistant_with_prompt(Some(raw.trim()))?;
                } else if let Some(raw) = action_id.strip_prefix("zed: tab size:") {
                    let parsed = raw.trim().parse::<usize>().map_err(|_| {
                        SurfaceError::Platform(format!(
                            "invalid tab size '{}': expected integer 1..=16",
                            raw.trim()
                        ))
                    })?;
                    let size = self.zed_delta.set_tab_size(parsed, kiosk)?;
                    self.status_message = format!("Tab size: {size}.");
                } else if let Some(label) = action_id.strip_prefix("task: spawn:") {
                    self.run_zed_task_by_label(label.trim())?;
                } else if let Some(label) = action_id.strip_prefix("debugger: start:") {
                    self.start_zed_debug_by_label(label.trim())?;
                } else if let Some(raw) = action_id.strip_prefix("zed: font size:") {
                    let pt = raw.trim().parse::<u16>().map_err(|_| {
                        SurfaceError::Platform(format!(
                            "invalid font size '{}': expected integer 8..=36",
                            raw.trim()
                        ))
                    })?;
                    let applied = self.zed_delta.set_buffer_font_size(pt, kiosk)?;
                    self.status_message = format!("Buffer font size: {applied}pt.");
                } else if let Some(label) = action_id.strip_prefix("history: snapshot:") {
                    let _ = self.record_local_history_snapshot(Some(label.trim()))?;
                } else if let Some(raw_id) = action_id.strip_prefix("history: restore:") {
                    let snap_id = raw_id.trim().parse::<u64>().map_err(|_| {
                        SurfaceError::Platform(format!(
                            "invalid local history snapshot id '{}'",
                            raw_id.trim()
                        ))
                    })?;
                    self.restore_local_history_snapshot(snap_id)?;
                } else if let Some(raw_url) = action_id.strip_prefix("preview: open url:") {
                    if kiosk {
                        return Err(SurfaceError::TvKioskReadOnly);
                    }
                    let trimmed = raw_url.trim();
                    if trimmed.is_empty() {
                        return Err(SurfaceError::Platform(
                            "browser url cannot be empty".to_owned(),
                        ));
                    }
                    self.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::BrowserNavigate {
                            url: trimmed.to_owned(),
                        },
                    )?;
                    self.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::PreviewSetMode(
                            crate::subsystems::PreviewSurfaceMode::Browser,
                        ),
                    )?;
                    self.preview_mode = crate::subsystems::PreviewSurfaceMode::Browser;
                    let shown = self
                        .shell
                        .subsystems()
                        .simple_browser
                        .current_url
                        .as_deref()
                        .unwrap_or(trimmed);
                    self.status_message = format!("Opened browser URL: {shown}");
                } else if let Some(raw_page) = action_id.strip_prefix("preview: pdf goto:") {
                    let page = raw_page.trim().parse::<u32>().map_err(|_| {
                        SurfaceError::Platform(format!("invalid pdf page: {}", raw_page.trim()))
                    })?;
                    if page == 0 {
                        return Err(SurfaceError::Platform(
                            "pdf page must be at least 1".to_owned(),
                        ));
                    }
                    let max = self.shell.subsystems().pdf_viewer.total_pages.max(1);
                    let clamped = page.min(max);
                    self.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::PdfGotoPage { page: clamped },
                    )?;
                    if let Some(rel_path) = self.shell.subsystems().pdf_viewer.path.clone() {
                        let _ = self.render_workspace_media_page_async(
                            "",
                            rel_path,
                            768,
                            768,
                            clamped.saturating_sub(1) as usize,
                        );
                    }
                    self.status_message = format!("PDF page {clamped}/{max}.");
                } else if let Some(raw_url) = action_id.strip_prefix("delta: preview url:") {
                    let trimmed = raw_url.trim();
                    if trimmed.is_empty() {
                        return Err(SurfaceError::Platform(
                            "delta preview url cannot be empty".to_owned(),
                        ));
                    }
                    let _ = self
                        .zed_delta
                        .toggle_embedded_preview(Some(trimmed), kiosk)?;
                    let shown = self
                        .zed_delta
                        .embedded_preview_url
                        .as_deref()
                        .unwrap_or(trimmed);
                    self.status_message = format!("Opened embedded Delta preview: {shown}");
                } else if let Some(raw_idx) = action_id.strip_prefix("lsp: apply code action:") {
                    if kiosk {
                        return Err(SurfaceError::TvKioskReadOnly);
                    }
                    let idx = raw_idx.trim().parse::<usize>().map_err(|_| {
                        SurfaceError::Platform(format!(
                            "invalid code action index: {}",
                            raw_idx.trim()
                        ))
                    })?;
                    let _ = self.apply_lsp_code_action(idx)?;
                } else if let Some(raw_name) = action_id.strip_prefix("lsp: rename:") {
                    self.run_lsp_rename(Some(raw_name.trim()), kiosk)?;
                } else if let Some(raw_pid) = action_id.strip_prefix("processes: terminate:") {
                    if kiosk {
                        return Err(SurfaceError::TvKioskReadOnly);
                    }
                    let pid = raw_pid.trim().parse::<u32>().map_err(|_| {
                        SurfaceError::Platform(format!("invalid process pid: {}", raw_pid.trim()))
                    })?;
                    if pid == 0 {
                        return Err(SurfaceError::Platform(
                            "process pid must be positive".to_owned(),
                        ));
                    }
                    self.shell.subsystems_mut().processes.terminate(pid)?;
                    self.status_message = format!("Terminated process {pid}.");
                } else if let Some(raw_chan) = action_id.strip_prefix("output: select:") {
                    let chan = raw_chan.trim();
                    if chan.is_empty()
                        || !self.shell.subsystems().output.channels.contains_key(chan)
                    {
                        return Err(SurfaceError::Platform(format!(
                            "output channel not found: {chan}"
                        )));
                    }
                    self.shell.subsystems_mut().output.active_channel = chan.to_owned();
                    self.status_message = format!("Selected output channel: {chan}.");
                } else if let Some(raw_id) = action_id.strip_prefix("plugins: install:") {
                    if kiosk {
                        return Err(SurfaceError::TvKioskReadOnly);
                    }
                    let id = raw_id.trim();
                    if id.is_empty() {
                        return Err(SurfaceError::Platform(
                            "plugin id cannot be empty".to_owned(),
                        ));
                    }
                    self.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::PluginInstall {
                            plugin_id: id.to_owned(),
                        },
                    )?;
                    self.status_message = format!("Installed plugin: {id}.");
                } else if let Some(raw_id) = action_id.strip_prefix("plugins: enable:") {
                    if kiosk {
                        return Err(SurfaceError::TvKioskReadOnly);
                    }
                    let id = raw_id.trim();
                    if id.is_empty() {
                        return Err(SurfaceError::Platform(
                            "plugin id cannot be empty".to_owned(),
                        ));
                    }
                    self.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::PluginSetEnabled {
                            plugin_id: id.to_owned(),
                            enabled: true,
                        },
                    )?;
                    self.status_message = format!("Enabled plugin: {id}.");
                } else if let Some(raw_id) = action_id.strip_prefix("plugins: disable:") {
                    if kiosk {
                        return Err(SurfaceError::TvKioskReadOnly);
                    }
                    let id = raw_id.trim();
                    if id.is_empty() {
                        return Err(SurfaceError::Platform(
                            "plugin id cannot be empty".to_owned(),
                        ));
                    }
                    self.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::PluginSetEnabled {
                            plugin_id: id.to_owned(),
                            enabled: false,
                        },
                    )?;
                    self.status_message = format!("Disabled plugin: {id}.");
                } else if let Some(raw_id) = action_id.strip_prefix("plugins: uninstall:") {
                    if kiosk {
                        return Err(SurfaceError::TvKioskReadOnly);
                    }
                    let id = raw_id.trim();
                    if id.is_empty() {
                        return Err(SurfaceError::Platform(
                            "plugin id cannot be empty".to_owned(),
                        ));
                    }
                    if !self.shell.subsystems_mut().plugins.uninstall(id) {
                        return Err(SurfaceError::Platform(format!("plugin not found: {id}")));
                    }
                    self.status_message = format!("Uninstalled plugin: {id}.");
                } else if let Some(raw_root) = action_id.strip_prefix("workspace: add root:") {
                    if kiosk {
                        return Err(SurfaceError::TvKioskReadOnly);
                    }
                    let trimmed = raw_root.trim();
                    if trimmed.is_empty()
                        || trimmed.contains("..")
                        || trimmed
                            .chars()
                            .any(|c| c.is_control() || srx_proto::is_invisible_or_control(c))
                    {
                        return Err(SurfaceError::Platform(format!(
                            "invalid workspace root: {trimmed}"
                        )));
                    }
                    self.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::WorkspaceAddRoot(trimmed.to_owned()),
                    )?;
                    self.status_message = format!("Added workspace root: {trimmed}.");
                } else if let Some(raw_profile) = action_id.strip_prefix("profile: switch:") {
                    if kiosk {
                        return Err(SurfaceError::TvKioskReadOnly);
                    }
                    let name = raw_profile.trim();
                    if name.is_empty()
                        || !self
                            .shell
                            .subsystems()
                            .workspace_trust
                            .profiles
                            .iter()
                            .any(|p| p == name)
                    {
                        return Err(SurfaceError::Platform(format!("unknown profile: {name}")));
                    }
                    self.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::ProfileSwitch(name.to_owned()),
                    )?;
                    self.status_message = format!("Active profile: {name}.");
                } else if let Some(raw_q) = action_id.strip_prefix("marketplace: search:") {
                    let q = raw_q.trim().to_owned();
                    self.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::MarketplaceSetQuery { query: q },
                    )?;
                    let sanitized = self.shell.subsystems().marketplace.query.clone();
                    self.status_message = if sanitized.is_empty() {
                        "Marketplace search cleared.".to_owned()
                    } else {
                        format!("Marketplace search: {sanitized}.")
                    };
                } else if let Some(raw_tap) = action_id.strip_prefix("marketplace: tap:") {
                    let trimmed = raw_tap.trim();
                    if trimmed.is_empty()
                        || trimmed.eq_ignore_ascii_case("all")
                        || trimmed.eq_ignore_ascii_case("none")
                    {
                        self.shell.dispatch_subsystem_action(
                            crate::subsystems::SubsystemAction::MarketplaceSelectTap { tap: None },
                        )?;
                        self.status_message = "Selected default marketplace tap.".to_owned();
                    } else {
                        self.shell.dispatch_subsystem_action(
                            crate::subsystems::SubsystemAction::MarketplaceSelectTap {
                                tap: Some(trimmed.to_owned()),
                            },
                        )?;
                        if self.shell.subsystems().marketplace.selected_tap.is_none() {
                            return Err(SurfaceError::Platform(format!(
                                "invalid marketplace tap: {trimmed}"
                            )));
                        }
                        let active = self.shell.subsystems().marketplace.active_tap().to_owned();
                        self.status_message = format!("Selected marketplace tap: {active}.");
                    }
                } else if let Some(raw_shard) = action_id.strip_prefix("marketplace: shard:") {
                    let trimmed = raw_shard.trim();
                    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                        self.shell.dispatch_subsystem_action(
                            crate::subsystems::SubsystemAction::MarketplaceSelectShard {
                                shard_id: None,
                            },
                        )?;
                        self.status_message = "Cleared marketplace shard filter.".to_owned();
                    } else {
                        self.shell.dispatch_subsystem_action(
                            crate::subsystems::SubsystemAction::MarketplaceSelectShard {
                                shard_id: Some(trimmed.to_owned()),
                            },
                        )?;
                        if self.shell.subsystems().marketplace.selected_shard.is_none() {
                            return Err(SurfaceError::Platform(format!(
                                "invalid marketplace shard: {trimmed}"
                            )));
                        }
                        self.status_message = format!("Selected marketplace shard: {trimmed}.");
                    }
                } else if let Some(raw_path) = action_id.strip_prefix("notebook: open:") {
                    if kiosk {
                        return Err(SurfaceError::TvKioskReadOnly);
                    }
                    let rel = raw_path.trim();
                    if !rel.to_ascii_lowercase().ends_with(".ipynb") {
                        return Err(SurfaceError::Platform(
                            "notebook path must end with .ipynb".to_owned(),
                        ));
                    }
                    let Some(root) = self.workspace.root.clone() else {
                        return Err(SurfaceError::Platform(
                            "no active workspace root".to_owned(),
                        ));
                    };
                    let abs = crate::workspace::resolve_confined_path(&root, rel)?;
                    let bytes = crate::workspace::read_capped_regular_file(&abs, 1_048_576, rel)?;
                    let raw_json = String::from_utf8(bytes).map_err(|_| {
                        SurfaceError::Platform("notebook file is not valid UTF-8".to_owned())
                    })?;
                    self.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::NotebookOpenIpynb { raw_json },
                    )?;
                    let nb = &self.shell.subsystems().notebook;
                    let cells = nb.outline.len();
                    let kernel = nb.selected_kernel.as_deref().unwrap_or("none");
                    self.status_message =
                        format!("Opened notebook '{rel}' ({cells} cell(s), kernel: {kernel}).");
                } else if let Some(raw_line) = action_id.strip_prefix("debug: console:") {
                    if kiosk {
                        return Err(SurfaceError::TvKioskReadOnly);
                    }
                    let trimmed = raw_line.trim();
                    if trimmed.is_empty() {
                        return Err(SurfaceError::Platform(
                            "debug console input cannot be empty".to_owned(),
                        ));
                    }
                    self.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::DebugAppendConsole {
                            line: trimmed.to_owned(),
                        },
                    )?;
                    self.status_message = "Appended debug console line.".to_owned();
                } else if let Some(raw_expr) = action_id.strip_prefix("debug: add watch:") {
                    self.evaluate_dap_watch(raw_expr.trim())?;
                } else if let Some(raw_spec) = action_id.strip_prefix("debug: add breakpoint:") {
                    if kiosk {
                        return Err(SurfaceError::TvKioskReadOnly);
                    }
                    let Some((rel_raw, line_raw)) = raw_spec.trim().rsplit_once(':') else {
                        return Err(SurfaceError::Platform(
                            "expected debug: add breakpoint:<path>:<line>".to_owned(),
                        ));
                    };
                    let rel = rel_raw.trim();
                    if rel.is_empty()
                        || rel.starts_with('/')
                        || rel.contains("..")
                        || rel.contains('\\')
                        || rel
                            .chars()
                            .any(|c| c.is_control() || srx_proto::is_invisible_or_control(c))
                    {
                        return Err(SurfaceError::Platform(format!(
                            "invalid breakpoint path: {rel}"
                        )));
                    }
                    let line_1based = line_raw
                        .trim()
                        .parse::<usize>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or_else(|| {
                            SurfaceError::Platform(format!(
                                "invalid breakpoint line: {}",
                                line_raw.trim()
                            ))
                        })?;
                    let exists = self
                        .zed_dap
                        .breakpoints()
                        .iter()
                        .any(|bp| bp.rel_path == rel && bp.line_1based == line_1based);
                    if !exists {
                        let _ = self.zed_dap.add_breakpoint(
                            rel,
                            line_1based,
                            crate::zed_runtime::DapBreakpointKind::Line,
                            kiosk,
                        )?;
                    }
                    let line_u32 = u32::try_from(line_1based).unwrap_or(u32::MAX);
                    let sub_exists = self
                        .shell
                        .subsystems()
                        .debug
                        .breakpoints
                        .iter()
                        .any(|bp| bp.path == rel && bp.line == line_u32);
                    if !sub_exists {
                        self.shell.dispatch_subsystem_action(
                            crate::subsystems::SubsystemAction::DebugAddBreakpoint {
                                path: rel.to_owned(),
                                line: line_u32,
                                kind: crate::subsystems::BreakpointKind::Line,
                            },
                        )?;
                    }
                    self.sync_dap_breakpoints_for_file(rel);
                    self.status_message = format!("Added breakpoint {rel}:{line_1based}.");
                } else if let Some(raw_query) = action_id.strip_prefix("search: project:") {
                    let query = raw_query.trim();
                    if query.is_empty()
                        || query
                            .chars()
                            .any(|c| c.is_control() || srx_proto::is_invisible_or_control(c))
                    {
                        return Err(SurfaceError::Platform(
                            "project search query must be non-empty without control characters"
                                .to_owned(),
                        ));
                    }
                    self.sidebar_collapsed = false;
                    self.active_input = crate::gpui_app::InputTarget::WorkspaceSearch;
                    self.workspace.workspace_search_query = query.to_owned();
                    let _ = self.run_workspace_search()?;
                } else {
                    return Err(SurfaceError::Platform(format!(
                        "unknown palette action: {action_id}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Inserts a loaded Zed snippet matched by prefix, name, substring, or cursor trigger.
    pub fn insert_zed_snippet_by_query(&mut self, query: Option<&str>) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let (entry, replace_range) = match query.map(str::trim).filter(|q| !q.is_empty()) {
            Some(q) => {
                if q.chars().any(srx_proto::is_invisible_or_control) {
                    return Err(SurfaceError::Platform(
                        "snippet query contains invisible or control characters".to_owned(),
                    ));
                }
                let q_lower = q.to_ascii_lowercase();
                let found = self
                    .zed_delta
                    .snippets
                    .find_by_prefix(q)
                    .or_else(|| {
                        self.zed_delta
                            .snippets
                            .entries()
                            .iter()
                            .find(|e| e.name.eq_ignore_ascii_case(q))
                    })
                    .or_else(|| {
                        self.zed_delta.snippets.entries().iter().find(|e| {
                            e.name.to_ascii_lowercase().contains(&q_lower)
                                || e.prefixes
                                    .iter()
                                    .any(|p| p.to_ascii_lowercase().contains(&q_lower))
                        })
                    })
                    .cloned()
                    .ok_or_else(|| SurfaceError::Platform(format!("unknown snippet '{q}'")))?;
                (found, None)
            }
            None => {
                let cursor_match = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .and_then(|d| d.word_prefix_before_caret())
                    .and_then(|(s, e, tok)| {
                        self.zed_delta
                            .snippets
                            .find_by_prefix(&tok)
                            .cloned()
                            .map(|entry| (entry, Some((s, e))))
                    });
                if let Some(m) = cursor_match {
                    m
                } else {
                    let first = self
                        .zed_delta
                        .snippets
                        .entries()
                        .first()
                        .cloned()
                        .ok_or_else(|| SurfaceError::Platform("no snippets loaded".to_owned()))?;
                    (first, None)
                }
            }
        };
        let expanded = srx_editor::parse_and_expand_snippet(&entry.body);
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        if let Some((start_b, end_b)) = replace_range {
            doc.replace_byte_range(start_b..end_b, &expanded.text, kiosk)?;
        } else {
            doc.insert_text_at_cursor(&expanded.text, kiosk)?;
        }
        let rel = doc.rel_path.clone();
        let ln = doc.cursor_line + 1;
        let line_delta = expanded.text.matches('\n').count() as isize;
        let author = UiDeltaAuthor::Human("local-user".to_owned());
        let _ = self.zed_delta.record_edit_op(
            author.clone(),
            &rel,
            ln,
            ln,
            line_delta,
            "Inserted snippet",
            kiosk,
        );
        self.sync_delta_record_op(&author, &rel, ln, ln, line_delta, "Inserted snippet");
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        let _ = self.zed_collab.on_local_edit();
        self.status_message = format!(
            "Inserted snippet '{}' ({} B).",
            entry.name,
            expanded.text.len()
        );
        Ok(())
    }

    /// Configures a self-hosted collab relay URL (blocks proprietary clouds and SSRF targets).
    pub fn set_collab_relay_url(&mut self, raw_url: &str) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        self.zed_collab.set_relay_url(raw_url.trim(), kiosk)?;
        self.status_message = format!("Configured self-hosted relay '{}'.", raw_url.trim());
        Ok(())
    }

    /// Creates and selects a collab channel from a human-readable name.
    pub fn create_collab_channel_by_name(
        &mut self,
        raw_name: &str,
    ) -> Result<String, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let name = raw_name.trim();
        let slug: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let id = if slug.is_empty() {
            "general".to_owned()
        } else {
            slug
        };
        self.zed_collab
            .create_channel(id.clone(), name.to_owned(), kiosk)?;
        self.status_message = format!("Created collab channel '{name}' ({id}).");
        Ok(id)
    }

    /// Deletes a collab channel by ID.
    pub fn delete_collab_channel_by_id(&mut self, id: &str) -> Result<(), SurfaceError> {
        self.zed_collab
            .delete_channel(id, self.shell.is_kiosk_tv())?;
        self.status_message = format!("Deleted collab channel '{id}'.");
        Ok(())
    }

    /// Removes a remote peer from the collab roster and clears any follow targeting that peer.
    pub fn remove_collab_peer_by_id(&mut self, peer_id: &str) -> Result<(), SurfaceError> {
        self.zed_collab
            .remove_peer(peer_id, self.shell.is_kiosk_tv())?;
        self.status_message = format!("Removed collab peer '{peer_id}'.");
        Ok(())
    }

    /// Toggles screen sharing inside an active collab call.
    pub fn toggle_collab_screen_share(&mut self) -> Result<bool, SurfaceError> {
        let active = self
            .zed_collab
            .toggle_screen_share(self.shell.is_kiosk_tv())?;
        self.status_message = if active {
            "Screen share active.".to_owned()
        } else {
            "Screen share stopped.".to_owned()
        };
        Ok(active)
    }

    /// Connects a targeted remote workspace (`ssh:<id>`, `wsl:<id>`, `devcontainer:<id>`, or existing id).
    pub fn connect_remote_target(&mut self, spec: &str) -> Result<String, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let spec = spec.trim();
        if let Some(existing) = self
            .zed_remote
            .sessions()
            .iter()
            .find(|s| s.id == spec)
            .cloned()
        {
            let id = existing.id.clone();
            self.zed_remote.connect(existing, kiosk)?;
            self.status_message = format!("Connected remote session '{id}'.");
            return Ok(id);
        }
        let (kind, transport, raw_id, trusted) = if let Some(id) = spec.strip_prefix("wsl:") {
            (
                crate::zed_runtime::RemoteTargetKind::Wsl2Vsock,
                "vsock",
                id,
                true,
            )
        } else if let Some(id) = spec.strip_prefix("devcontainer:") {
            (
                crate::zed_runtime::RemoteTargetKind::DevContainer,
                "devcontainer",
                id,
                self.zed_delta.workspace_trusted,
            )
        } else if let Some(id) = spec.strip_prefix("ssh:") {
            (crate::zed_runtime::RemoteTargetKind::Ssh, "ssh", id, true)
        } else {
            (crate::zed_runtime::RemoteTargetKind::Ssh, "ssh", spec, true)
        };
        let id = raw_id.trim().to_owned();
        let entry = crate::zed_runtime::RemoteSessionEntry {
            id: id.clone(),
            label: id.clone(),
            kind,
            transport: transport.to_owned(),
            trusted,
            connected: false,
            forwarded_ports: Vec::new(),
        };
        self.zed_remote.connect(entry, kiosk)?;
        self.status_message = format!("Connected remote session '{id}'.");
        Ok(id)
    }

    /// Disconnects a remote workspace session by ID.
    pub fn disconnect_remote_session(&mut self, id: &str) -> Result<(), SurfaceError> {
        self.zed_remote.disconnect(id, self.shell.is_kiosk_tv())?;
        self.status_message = format!("Disconnected remote session '{id}'.");
        Ok(())
    }

    /// Removes a remote workspace session by ID.
    pub fn remove_remote_session(&mut self, id: &str) -> Result<(), SurfaceError> {
        self.zed_remote
            .remove_session(id, self.shell.is_kiosk_tv())?;
        self.status_message = format!("Removed remote session '{id}'.");
        Ok(())
    }

    /// Forwards a port on the specified remote session.
    pub fn forward_remote_port(&mut self, id: &str, port: u16) -> Result<(), SurfaceError> {
        self.zed_remote
            .forward_port(id, port, self.shell.is_kiosk_tv())?;
        self.status_message = format!("Forwarded port {port} on '{id}'.");
        Ok(())
    }

    /// Closes a forwarded port on the specified remote session.
    pub fn unforward_remote_port(&mut self, id: &str, port: u16) -> Result<(), SurfaceError> {
        self.zed_remote
            .unforward_port(id, port, self.shell.is_kiosk_tv())?;
        self.status_message = format!("Closed forwarded port {port} on '{id}'.");
        Ok(())
    }

    /// Installs a signed WASI 0.3 extension parsed from `<id>` or `<id>@<version>`.
    pub fn install_wasi_extension_spec(&mut self, raw: &str) -> Result<String, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let raw = raw.trim();
        let (id, version) = if raw.is_empty() {
            ("zed-rust-analyzer".to_owned(), "0.3.0".to_owned())
        } else if let Some((name, ver)) = raw.split_once('@') {
            let id = name.trim().to_owned();
            let ver = if ver.trim().is_empty() {
                "0.3.0".to_owned()
            } else {
                ver.trim().to_owned()
            };
            (id, ver)
        } else {
            (raw.to_owned(), "0.3.0".to_owned())
        };
        let entry = crate::zed_runtime::WasiExtensionEntry {
            id: id.clone(),
            version: version.clone(),
            verified_signature: true,
            capabilities: vec!["lsp".to_owned()],
            enabled: true,
        };
        self.zed_extensions.install(entry, kiosk)?;
        self.status_message = format!("Installed signed WASI extension '{id}' v{version}.");
        Ok(id)
    }

    /// Toggles a signed WASI 0.3 extension by ID.
    pub fn toggle_wasi_extension_by_id(&mut self, id: &str) -> Result<bool, SurfaceError> {
        let enabled = self
            .zed_extensions
            .toggle_enabled(id, self.shell.is_kiosk_tv())?;
        let state = if enabled { "enabled" } else { "disabled" };
        self.status_message = format!("WASI extension '{id}' {state}.");
        Ok(enabled)
    }

    /// Uninstalls a signed WASI 0.3 extension by ID.
    pub fn uninstall_wasi_extension_by_id(&mut self, id: &str) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !self.zed_extensions.extensions().iter().any(|e| e.id == id) {
            return Err(SurfaceError::Platform(format!(
                "WASI extension not found: {id}"
            )));
        }
        self.zed_extensions.uninstall(id, kiosk)?;
        self.status_message = format!("Removed WASI extension '{id}'.");
        Ok(())
    }

    fn sync_dap_breakpoints_for_file(&self, rel_path: &str) {
        if let Some(sid) = self.zed_dap.session_id.clone()
            && sid.starts_with("dap-")
            && let Some(dir) = self.shell.daemon_state_dir()
        {
            let file_bps: Vec<srx_proto::DapBreakpointInputDto> = self
                .zed_dap
                .breakpoints()
                .iter()
                .filter(|bp| bp.enabled && bp.rel_path == rel_path)
                .map(|bp| {
                    let (condition, log_message) = match &bp.kind {
                        crate::zed_runtime::DapBreakpointKind::Conditional(c) => {
                            (Some(c.clone()), None)
                        }
                        crate::zed_runtime::DapBreakpointKind::Logpoint(m) => {
                            (None, Some(m.clone()))
                        }
                        _ => (None, None),
                    };
                    srx_proto::DapBreakpointInputDto {
                        line: u32::try_from(bp.line_1based).unwrap_or(u32::MAX),
                        condition,
                        log_message,
                    }
                })
                .collect();
            let req = srx_proto::DapSetBreakpointsReq {
                session_id: sid,
                file_path: rel_path.to_owned(),
                breakpoints: file_bps,
            };
            let _ = self.dispatch_bg_ipc(move || {
                let _ = DesktopDaemonClient::new(dir).dap_set_breakpoints(&req);
                Box::new(|_view| {})
            });
        }
    }

    /// Jumps the active editor to a DAP breakpoint location (read-only; allowed in TV kiosk).
    pub fn jump_to_dap_breakpoint(&mut self, id: u64) -> Result<(), SurfaceError> {
        let Some((rel_path, line_1based)) = self
            .zed_dap
            .breakpoints()
            .iter()
            .find(|bp| bp.id == id)
            .map(|bp| (bp.rel_path.clone(), bp.line_1based))
        else {
            return Err(SurfaceError::Platform("breakpoint not found".to_owned()));
        };
        let same = self
            .workspace
            .active_doc
            .as_ref()
            .is_some_and(|d| d.rel_path == rel_path);
        if !same {
            self.open_workspace_file(&rel_path)?;
        }
        self.select_editor_line(line_1based.saturating_sub(1))?;
        self.status_message = format!("Jumped to breakpoint {rel_path}:{line_1based}.");
        Ok(())
    }

    /// Toggles a DAP breakpoint by ID and syncs enabled breakpoints to any live DAP session.
    pub fn toggle_dap_breakpoint_by_id(&mut self, id: u64) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let enabled = self.zed_dap.toggle_breakpoint(id, kiosk)?;
        if let Some(bp) = self.zed_dap.breakpoints().iter().find(|b| b.id == id) {
            let rel = bp.rel_path.clone();
            let line_u32 = u32::try_from(bp.line_1based).unwrap_or(u32::MAX);
            if let Some(sub_bp) = self
                .shell
                .subsystems_mut()
                .debug
                .breakpoints
                .iter_mut()
                .find(|s| s.path == rel && s.line == line_u32)
            {
                sub_bp.enabled = enabled;
            }
            self.sync_dap_breakpoints_for_file(&rel);
        }
        self.status_message = format!(
            "Breakpoint #{id} {}.",
            if enabled { "enabled" } else { "disabled" }
        );
        Ok(enabled)
    }

    /// Removes a DAP breakpoint by ID and syncs remaining breakpoints to any live DAP session.
    pub fn remove_dap_breakpoint(&mut self, id: u64) -> Result<(), SurfaceError> {
        let removed = self
            .zed_dap
            .remove_breakpoint(id, self.shell.is_kiosk_tv())?;
        let line_u32 = u32::try_from(removed.line_1based).unwrap_or(u32::MAX);
        self.shell
            .subsystems_mut()
            .debug
            .breakpoints
            .retain(|b| !(b.path == removed.rel_path && b.line == line_u32));
        self.sync_dap_breakpoints_for_file(&removed.rel_path);
        self.status_message = format!(
            "Removed breakpoint {}:{}.",
            removed.rel_path, removed.line_1based
        );
        Ok(())
    }

    /// Removes a watch expression from the DAP workbench model.
    pub fn remove_dap_watch(&mut self, expr: &str) -> Result<(), SurfaceError> {
        self.zed_dap.remove_watch(expr, self.shell.is_kiosk_tv())?;
        self.status_message = format!("Removed watch expression '{expr}'.");
        Ok(())
    }

    /// Adds or re-evaluates a DAP watch expression safely across idle and live sessions.
    pub fn evaluate_dap_watch(&mut self, expr: &str) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let expr = expr.trim();
        if expr.is_empty() {
            return Err(SurfaceError::Platform(
                "no expression to evaluate".to_owned(),
            ));
        }
        if expr.chars().any(srx_proto::is_invisible_or_control) {
            return Err(SurfaceError::Platform(
                "expression contains invisible or control characters".to_owned(),
            ));
        }
        self.zed_dap.add_watch(expr.to_owned(), kiosk)?;
        if let Some(dir) = self.shell.daemon_state_dir()
            && let Some(sid) = self
                .zed_dap
                .session_id
                .clone()
                .filter(|s| s.starts_with("dap-"))
        {
            let frame_id = self.zed_dap.call_stack.first().map(|f| f.id);
            let expr_req = expr.to_owned();
            self.status_message = format!("Evaluating '{expr_req}'...");
            let _ = self.dispatch_bg_ipc(move || {
                let res = DesktopDaemonClient::new(dir).dap_evaluate(&srx_proto::DapEvaluateReq {
                    session_id: sid,
                    expression: expr_req.clone(),
                    frame_id,
                    context: Some("watch".to_owned()),
                    approval_granted: false,
                });
                Box::new(move |view| match res {
                    Ok(resp) => {
                        view.zed_dap.set_watch_result(&expr_req, &resp.result);
                        view.zed_dap
                            .push_console_line(&format!("eval {expr_req} = {}", resp.result));
                        view.status_message = format!("Watch '{expr_req}' = {}", resp.result);
                    }
                    Err(err) => {
                        view.zed_dap
                            .push_console_line(&format!("eval {expr_req} error: {err}"));
                        view.status_message = format!("DAP evaluate failed: {err}");
                    }
                })
            });
        } else {
            self.zed_dap.set_watch_result(expr, "(session idle)");
            self.zed_dap.push_console_line(&format!("watch {expr}"));
            self.status_message = format!("Watch '{expr}' updated.");
        }
        Ok(())
    }

    /// Jumps to the next or previous `# %%` / `// %%` fenced REPL cell (read-only; kiosk-safe).
    /// Runs the active selection (or fenced cell when `selection_only == false`)
    /// inside a trust-gated, confined `srxd` PTY session and streams its output.
    pub fn run_repl_code(&mut self, selection_only: bool) -> Result<u64, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let ((code, from_selection), doc_cwd) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|doc| {
                let full = doc
                    .buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
                    .unwrap_or_default();
                let sel_ranges: Vec<(usize, usize)> = doc
                    .cursors
                    .selections
                    .iter()
                    .filter_map(|sel| {
                        let (start_ch, end_ch) = sel.ordered();
                        if start_ch.0 >= end_ch.0 {
                            return None;
                        }
                        let start_b =
                            usize::try_from(doc.buffer.char_to_byte(start_ch).ok()?.0).ok()?;
                        let end_b =
                            usize::try_from(doc.buffer.char_to_byte(end_ch).ok()?.0).ok()?;
                        Some((start_b, end_b))
                    })
                    .collect();
                let extracted = crate::zed_runtime::extract_repl_selection_or_cell(
                    &full,
                    &sel_ranges,
                    doc.cursor_line,
                );
                (
                    extracted,
                    self.workspace
                        .root
                        .as_ref()
                        .map(|p| p.display().to_string()),
                )
            })
            .unwrap_or_default();

        if selection_only && !from_selection {
            return Err(SurfaceError::Platform(
                "no active selection to run in REPL".to_owned(),
            ));
        }

        if self.shell.daemon_state_dir().is_some() {
            let (cell_id, marker) = self.zed_repl.begin_live_cell(code.clone(), kiosk)?;
            let payload = crate::zed_runtime::build_repl_pty_payload(&code, &marker);
            let session_id = match self.zed_repl.session_id.clone() {
                Some(sid) => sid,
                None => {
                    let req = SessionSpawnReq {
                        worktree_id: None,
                        cwd: doc_cwd,
                        program: None,
                        args: Vec::new(),
                        cols: Some(120),
                        rows: Some(32),
                    };
                    match self
                        .shell
                        .dispatch_live_action(DesktopLiveAction::SpawnSession(req))
                    {
                        Ok(DesktopLiveResult::Session(info)) => info.session_id,
                        Ok(_) => {
                            self.zed_repl
                                .complete_cell(cell_id, "error: unexpected daemon response");
                            return Err(SurfaceError::Platform(
                                "unexpected response spawning REPL session".to_owned(),
                            ));
                        }
                        Err(err) => {
                            self.zed_repl
                                .complete_cell(cell_id, &format!("error: {err}"));
                            return Err(err);
                        }
                    }
                }
            };
            let wreq = SessionWriteReq {
                session_id: session_id.clone(),
                data_utf8: payload,
            };
            if let Err(err) = self
                .shell
                .dispatch_live_action(DesktopLiveAction::WriteSession(wreq))
            {
                self.zed_repl
                    .complete_cell(cell_id, &format!("error: {err}"));
                return Err(err);
            }
            self.zed_repl.session_id = Some(session_id.clone());
            self.selected_session = Some(session_id.clone());
            self.terminal_drawer_open = true;
            self.mark_region_dirty(PartRegion::TerminalDock);
            self.mark_region_dirty(PartRegion::DiffDrawer);
            self.status_message = format!("Running REPL cell #{cell_id} in {session_id}...");
            return Ok(cell_id);
        }

        let cell_id = self.zed_repl.queue_cell(code, "queued", kiosk)?;
        self.terminal_drawer_open = true;
        self.mark_region_dirty(PartRegion::TerminalDock);
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.status_message = format!("Queued REPL cell #{cell_id}.");
        Ok(cell_id)
    }

    pub fn jump_to_repl_cell(&mut self, forward: bool) -> Result<usize, SurfaceError> {
        let Some((full, cur_line)) = self.workspace.active_doc.as_ref().map(|doc| {
            let text = doc
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
                .unwrap_or_default();
            (text, doc.cursor_line)
        }) else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let cells = crate::zed_runtime::list_repl_cell_ranges(&full);
        if cells.is_empty() {
            return Err(SurfaceError::Platform(
                "no fenced REPL cells (# %% or // %%) in active file".to_owned(),
            ));
        }
        let target = if forward {
            cells
                .iter()
                .find(|c| c.start_line_0based > cur_line)
                .unwrap_or(&cells[0])
        } else {
            cells
                .iter()
                .rev()
                .find(|c| c.start_line_0based < cur_line)
                .unwrap_or(&cells[cells.len() - 1])
        };
        let line_0 = target.start_line_0based;
        let line_1 = line_0 + 1;
        let idx = target.index_1based;
        let title = target.title.clone();
        self.select_editor_line(line_0)?;
        self.status_message = format!("REPL cell #{idx}: {title} (L{line_1}).");
        Ok(line_1)
    }

    /// Discovers test cases inside the active editor document while preserving known statuses.
    pub fn discover_tests_in_active_file(&mut self) -> Result<usize, SurfaceError> {
        let Some((rel_path, full_text)) = self.workspace.active_doc.as_ref().map(|doc| {
            let text = doc
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
                .unwrap_or_default();
            (doc.rel_path.clone(), text)
        }) else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let discovered = crate::subsystems::discover_tests_in_source(&rel_path, &full_text);
        let count = discovered.len();
        let panel = &mut self.shell.subsystems_mut().tests;
        for mut case in discovered {
            if let Some(existing) = panel.find_case(&case.id) {
                case.status = existing.status;
                case.duration_ms = existing.duration_ms;
            }
            panel.upsert_case(case);
        }
        self.status_message = format!("Discovered {count} test(s) in {rel_path}.");
        Ok(count)
    }

    /// Jumps the active editor to a discovered test case (read-only; allowed in TV kiosk).
    pub fn jump_to_test_case(&mut self, test_id: &str) -> Result<(), SurfaceError> {
        let Some((file_path, line, name)) = self
            .shell
            .subsystems()
            .tests
            .find_case(test_id)
            .map(|c| (c.file_path.clone(), c.line, c.name.clone()))
        else {
            return Err(SurfaceError::Platform("test case not found".to_owned()));
        };
        let same = self
            .workspace
            .active_doc
            .as_ref()
            .is_some_and(|d| d.rel_path == file_path);
        if !same {
            self.open_workspace_file(&file_path)?;
        }
        self.select_editor_line(line.saturating_sub(1) as usize)?;
        self.status_message = format!("Jumped to test {name} ({file_path}:{line}).");
        Ok(())
    }

    fn launch_rust_tests_scope(
        &mut self,
        scope: crate::subsystems::TestRunScope,
        status_fallback: String,
    ) -> Result<Option<srx_proto::LiveSessionInfo>, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !(self.shell.workspace_trusted() || self.zed_delta.workspace_trusted) {
            return Err(SurfaceError::Platform(
                "untrusted workspace: grant trust before running tests".to_owned(),
            ));
        }
        self.terminal_drawer_open = true;
        self.mark_region_dirty(PartRegion::TerminalDock);
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        if self.shell.daemon_state_dir().is_some()
            && let Some(root) = self.workspace.root.clone()
        {
            let (req, preview) = self
                .shell
                .subsystems()
                .tests
                .build_cargo_test_spawn_request(
                    &scope,
                    &root,
                    self.selected_worktree.clone(),
                    crate::terminal::DEFAULT_TERM_COLS as u16,
                    crate::terminal::DEFAULT_TERM_ROWS as u16,
                )?;
            let result = self
                .shell
                .dispatch_live_action(crate::daemon::DesktopLiveAction::SpawnSession(req))?;
            let crate::daemon::DesktopLiveResult::Session(info) = result else {
                return Err(SurfaceError::Platform(
                    "unexpected srxd response for SpawnSession".to_owned(),
                ));
            };
            let sid = info.session_id.clone();
            self.shell
                .subsystems_mut()
                .tests
                .begin_run(sid.clone(), scope, preview.clone());
            self.bottom_drawer_tab = srx_kit::BottomPanelTab::Terminal;
            self.selected_session = Some(sid.clone());
            self.terminal_emulators
                .entry(sid.clone())
                .or_insert_with(|| {
                    crate::terminal::TerminalScreen::new(
                        crate::terminal::DEFAULT_TERM_COLS,
                        crate::terminal::DEFAULT_TERM_ROWS,
                    )
                });
            self.status_message = format!("Running '{preview}' in session {sid}.");
            return Ok(Some(info));
        }
        self.shell.subsystems_mut().tests.last_run_scope = Some(scope);
        self.status_message = status_fallback;
        Ok(None)
    }

    /// Passively discovers Rust tests across the bound workspace root.
    pub fn discover_workspace_rust_tests(&mut self) -> Result<usize, SurfaceError> {
        let Some(root) = self.workspace.root.clone() else {
            return Err(SurfaceError::Platform(
                "no workspace directory configured".to_owned(),
            ));
        };
        let count = self.shell.discover_workspace_rust_tests(&root)?;
        self.status_message = format!("Discovered {count} workspace Rust test(s).");
        Ok(count)
    }

    /// Updates the Test Explorer substring filter query.
    pub fn set_test_filter_query(&mut self, query: &str) {
        self.shell
            .subsystems_mut()
            .tests
            .set_filter_query(query.to_owned());
        self.mark_region_dirty(PartRegion::WorkspaceRail);
        self.status_message = if query.is_empty() {
            "Cleared test filter query.".to_owned()
        } else {
            format!("Test query filter: '{query}'.")
        };
    }

    /// Runs a single discovered test case in a confined `srxd` PTY session (trust- and kiosk-gated).
    pub fn run_test_case_by_id(&mut self, test_id: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !(self.shell.workspace_trusted() || self.zed_delta.workspace_trusted) {
            return Err(SurfaceError::Platform(
                "untrusted workspace: grant trust before running tests".to_owned(),
            ));
        }
        let Some((file_path, name)) = self
            .shell
            .subsystems()
            .tests
            .find_case(test_id)
            .map(|c| (c.file_path.clone(), c.name.clone()))
        else {
            return Err(SurfaceError::Platform("test case not found".to_owned()));
        };
        if name.chars().any(|c| {
            srx_proto::is_invisible_or_control(c)
                || matches!(c, ';' | '|' | '&' | '`' | '$' | '\n' | '\r' | '"')
        }) {
            return Err(SurfaceError::Platform(
                "test name contains unsafe characters".to_owned(),
            ));
        }
        if file_path.ends_with(".py")
            || file_path.ends_with(".ts")
            || file_path.ends_with(".tsx")
            || file_path.ends_with(".js")
            || file_path.ends_with(".jsx")
        {
            let cmd = if file_path.ends_with(".py") {
                format!("pytest -k \"{name}\"\n")
            } else {
                format!("npm test -- \"{name}\"\n")
            };
            self.terminal_drawer_open = true;
            self.mark_region_dirty(PartRegion::TerminalDock);
            if self.selected_session.is_some() {
                let _ = self.send_session_input(cmd);
            }
            self.status_message = format!("Running test '{name}'.");
            return Ok(());
        }
        let _ = self.launch_rust_tests_scope(
            crate::subsystems::TestRunScope::Single(test_id.to_owned()),
            format!("Running test '{name}'."),
        )?;
        Ok(())
    }

    /// Runs all discovered tests or only failed tests (trust- and kiosk-gated).
    pub fn run_tests_batch(&mut self, failed_only: bool) -> Result<usize, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !(self.shell.workspace_trusted() || self.zed_delta.workspace_trusted) {
            return Err(SurfaceError::Platform(
                "untrusted workspace: grant trust before running tests".to_owned(),
            ));
        }
        let status_filter = if failed_only {
            Some(srx_editor::TestCaseStatus::Failed)
        } else {
            None
        };
        let count = self
            .shell
            .subsystems()
            .tests
            .model
            .filter(status_filter, "")
            .len();
        if failed_only && count == 0 {
            return Err(SurfaceError::Platform(
                "no failed tests to rerun".to_owned(),
            ));
        }
        let scope = if failed_only {
            crate::subsystems::TestRunScope::FailedOnly
        } else {
            crate::subsystems::TestRunScope::All
        };
        let _ = self.launch_rust_tests_scope(
            scope,
            format!(
                "Running {count} {}test(s).",
                if failed_only { "failed " } else { "" }
            ),
        )?;
        Ok(count)
    }

    /// Reruns the most recent Rust test selection in a confined `srxd` PTY session.
    pub fn rerun_last_tests(&mut self) -> Result<Option<srx_proto::LiveSessionInfo>, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !(self.shell.workspace_trusted() || self.zed_delta.workspace_trusted) {
            return Err(SurfaceError::Platform(
                "untrusted workspace: grant trust before running tests".to_owned(),
            ));
        }
        let Some(scope) = self.shell.subsystems().tests.last_run_scope.clone() else {
            return Err(SurfaceError::Platform(
                "no previous test run to rerun".to_owned(),
            ));
        };
        self.launch_rust_tests_scope(scope, "Rerunning last test selection.".to_owned())
    }

    /// Filters and executes matching Rust tests in a confined `srxd` PTY session.
    pub fn run_filtered_tests(
        &mut self,
        query: &str,
    ) -> Result<Option<srx_proto::LiveSessionInfo>, SurfaceError> {
        self.set_test_filter_query(query);
        self.launch_rust_tests_scope(
            crate::subsystems::TestRunScope::Filter(query.to_owned()),
            format!("Running tests matching '{query}'."),
        )
    }

    fn resolve_named_layout_name(&self, raw_name: Option<&str>, fallback_first: bool) -> String {
        if let Some(name) = raw_name.map(str::trim).filter(|s| !s.is_empty()) {
            return name.to_owned();
        }
        let buf = self.editor_line_buf.trim();
        if !buf.is_empty() {
            return buf.to_owned();
        }
        if fallback_first && let Some(first) = self.shell.ide().named_layouts.list().first() {
            return first.name.clone();
        }
        "default".to_owned()
    }

    /// Saves the current desktop panel visibility and split count as a named layout preset.
    pub fn save_named_layout(&mut self, raw_name: Option<&str>) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let name = self.resolve_named_layout_name(raw_name, false);
        if name.len() > 64 || name.chars().any(srx_proto::is_invisible_or_control) {
            return Err(SurfaceError::Platform(
                "invalid named layout identifier".to_owned(),
            ));
        }
        let mut pane_ids = Vec::new();
        self.workspace.splits.root.leaf_ids(&mut pane_ids);
        let layout = srx_kit::NamedLayout {
            name: name.clone(),
            primary_sidebar: !self.sidebar_collapsed,
            secondary_sidebar: self.inspector_open,
            bottom_panel: self.terminal_drawer_open,
            bottom_tab: self.bottom_drawer_tab,
            centered: self.centered_layout_enabled,
            group_count: pane_ids.len().max(1) as u16,
        };
        let ide = self.shell.ide_mut();
        ide.secondary_sidebar.visible = layout.secondary_sidebar;
        ide.bottom_panel.visible = layout.bottom_panel;
        ide.bottom_panel.active_tab = layout.bottom_tab;
        ide.centered_layout.enabled = layout.centered;
        ide.named_layouts.save(layout)?;
        self.status_message = format!("Saved named layout '{name}'.");
        Ok(name)
    }

    /// Restores a saved named layout preset across both `IdeWorkbenchController` and GPUI state.
    pub fn restore_named_layout(&mut self, raw_name: Option<&str>) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let name = self.resolve_named_layout_name(raw_name, true);
        if name.len() > 64 || name.chars().any(srx_proto::is_invisible_or_control) {
            return Err(SurfaceError::Platform(
                "invalid named layout identifier".to_owned(),
            ));
        }
        let layout = self
            .shell
            .ide()
            .named_layouts
            .get(&name)
            .cloned()
            .ok_or_else(|| SurfaceError::Platform(format!("named layout not found: {name}")))?;
        self.shell
            .dispatch_ide_action(crate::ide::IdeAction::RestoreNamedLayout {
                name: name.clone(),
            })?;
        self.sidebar_collapsed = !layout.primary_sidebar;
        self.inspector_open = layout.secondary_sidebar;
        self.terminal_drawer_open = layout.bottom_panel;
        self.bottom_drawer_tab = layout.bottom_tab;
        self.centered_layout_enabled = layout.centered;
        self.status_message = format!("Restored named layout '{name}'.");
        Ok(name)
    }

    /// Deletes a saved named layout preset by name.
    pub fn delete_named_layout(&mut self, raw_name: Option<&str>) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let name = self.resolve_named_layout_name(raw_name, false);
        if name.len() > 64 || name.chars().any(srx_proto::is_invisible_or_control) {
            return Err(SurfaceError::Platform(
                "invalid named layout identifier".to_owned(),
            ));
        }
        self.shell
            .dispatch_ide_action(crate::ide::IdeAction::DeleteNamedLayout { name: name.clone() })?;
        self.status_message = format!("Deleted named layout '{name}'.");
        Ok(name)
    }

    pub(crate) fn active_frontier_session_id(&self) -> Option<[u8; 16]> {
        self.selected_session
            .as_deref()
            .or(self.oc.active_session_id.as_deref())
            .or(self.oc.active_thread_id.as_deref())
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(|id| derive_frontier_id_16("session", id))
    }

    pub(crate) fn active_frontier_branch_id(&self) -> Option<[u8; 16]> {
        self.active_worktree_id()
            .map(|id| id.trim().to_owned())
            .filter(|id| !id.is_empty())
            .map(|id| derive_frontier_id_16("branch", &id))
    }

    fn dispatch_frontier_rule_action(
        &mut self,
        op: &str,
        rule_id: Option<&str>,
        kiosk: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(dir) = self.shell.daemon_state_dir() else {
            self.status_message = format!(
                "Standalone mode (no srxd state dir). Use `srx frontier rules-{op} <rule-id>`."
            );
            return Ok(());
        };
        let Some(clean_id) = rule_id
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 128
                    && !s
                        .chars()
                        .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
            })
            .map(str::to_owned)
        else {
            self.status_message = format!(
                "No rule ID selected. Specify a rule ID or use `srx frontier rules-{op} <rule-id>`."
            );
            return Ok(());
        };
        let (opcode, req, verb) = match op {
            "inspect" => (
                srx_proto::rpc_kind::CMD_RULE_INSPECT,
                serde_json::json!({ "rule_id": clean_id }),
                "Rules inspect",
            ),
            "promote" => (
                srx_proto::rpc_kind::CMD_RULE_PROMOTE,
                serde_json::json!({
                    "rule_id": clean_id,
                    "clean_control_ok": false,
                    "planted_positive_ok": false,
                    "now_ns": serde_json::Value::Null
                }),
                "Rules promote",
            ),
            _ => (
                srx_proto::rpc_kind::CMD_RULE_QUARANTINE,
                serde_json::json!({
                    "rule_id": clean_id,
                    "now_ns": serde_json::Value::Null
                }),
                "Rules quarantine",
            ),
        };
        self.status_message = format!("{verb}: {clean_id}...");
        let _ = self.dispatch_bg_ipc(move || {
            let result = DesktopDaemonClient::new(dir).frontier_call_json(opcode, &req);
            Box::new(move |view| {
                view.status_message = match result {
                    Ok(v) => format!(
                        "{verb} {}: {}",
                        clean_id,
                        v["rule"]["state"].as_str().unwrap_or("unknown")
                    ),
                    Err(e) => format!("{verb} failed: {e}"),
                };
            })
        });
        Ok(())
    }

    fn apply_zed_theme_mode(&mut self, mode: srx_kit::ZedThemeMode) {
        let polarity = match mode {
            srx_kit::ZedThemeMode::Light => srx_kit::ThemePolarityMode::Light,
            srx_kit::ZedThemeMode::Dark => srx_kit::ThemePolarityMode::Dark,
            srx_kit::ZedThemeMode::System => srx_kit::CANONICAL_SURFACE_DEFAULTS.theme_mode,
        };
        self.theme_polarity_pinned = mode != srx_kit::ZedThemeMode::System;
        let _ = self
            .shell
            .set_theme_polarity(polarity, !self.os_prefers_dark);
    }

    fn apply_zed_base_keymap(&mut self, km: srx_kit::ZedBaseKeymap) {
        self.keymap_preset = match km {
            srx_kit::ZedBaseKeymap::SublimeText => srx_kit::KeymapPreset::Sublime,
            _ => srx_kit::KeymapPreset::Cua,
        };
    }

    fn launch_zed_task_in_terminal(&mut self, label: &str) {
        let task = self
            .zed_delta
            .tasks
            .iter()
            .find(|t| t.label == label)
            .cloned();
        self.terminal_drawer_open = true;
        self.mark_region_dirty(PartRegion::TerminalDock);
        if let Some(task) = task
            && let Some(dir) = self.shell.daemon_state_dir()
        {
            let task_label = task.label.clone();
            let req = SessionSpawnReq {
                worktree_id: None,
                cwd: self
                    .workspace
                    .root
                    .as_ref()
                    .map(|p| p.display().to_string()),
                program: Some(task.command),
                args: task.args,
                cols: Some(120),
                rows: Some(32),
            };
            self.status_message = format!("Spawning Zed task: {task_label}...");
            let _ = self.dispatch_bg_ipc(move || {
                let res =
                    DesktopDaemonClient::new(dir).execute(DesktopLiveAction::SpawnSession(req));
                Box::new(move |view| match res {
                    Ok(DesktopLiveResult::Session(info)) => {
                        let sid = info.session_id;
                        view.selected_session = Some(sid.clone());
                        view.status_message =
                            format!("Running Zed task '{task_label}' (session {sid}).");
                    }
                    Ok(_) => {}
                    Err(err) => {
                        view.status_message =
                            format!("Zed task '{task_label}' launch failed: {err}");
                    }
                })
            });
        } else {
            self.status_message = format!("Spawned Zed task: {label}.");
        }
    }

    fn dispatch_dap_step(
        &mut self,
        action: DapStepAction,
        label: &str,
        kiosk: bool,
    ) -> Result<(), SurfaceError> {
        let prev_sid = self.zed_dap.session_id.clone();
        self.zed_dap.step(action, kiosk)?;
        if let Some(sid) = prev_sid
            && let Some(dir) = self.shell.daemon_state_dir()
        {
            if sid.starts_with("dap-") {
                let kind = match action {
                    DapStepAction::Continue => srx_proto::DapStepKind::Continue,
                    DapStepAction::Pause => srx_proto::DapStepKind::Pause,
                    DapStepAction::StepOver => srx_proto::DapStepKind::StepOver,
                    DapStepAction::StepInto => srx_proto::DapStepKind::StepInto,
                    DapStepAction::StepOut => srx_proto::DapStepKind::StepOut,
                    DapStepAction::Restart => srx_proto::DapStepKind::Restart,
                    DapStepAction::Stop => srx_proto::DapStepKind::Stop,
                };
                let step_label = label.to_owned();
                let _ = self.dispatch_bg_ipc(move || {
                    let client = DesktopDaemonClient::new(dir);
                    if matches!(kind, srx_proto::DapStepKind::Stop) {
                        let _ = client.dap_stop(&srx_proto::DapStopReq { session_id: sid });
                        return Box::new(move |view| {
                            view.zed_dap.active = false;
                            view.zed_dap.paused = false;
                            view.zed_dap.session_id = None;
                            view.zed_dap.call_stack.clear();
                            view.zed_dap.variables.clear();
                            view.status_message = "DAP session stopped.".to_owned();
                        });
                    }
                    let step_res = client.dap_step(&srx_proto::DapStepReq {
                        session_id: sid.clone(),
                        action: kind,
                        thread_id: None,
                    });
                    let (frames, vars) = match &step_res {
                        Ok(resp) if resp.paused => {
                            let st = client
                                .dap_stack_trace(&srx_proto::DapStackTraceReq {
                                    session_id: sid.clone(),
                                    thread_id: resp.stopped_thread_id,
                                    start_frame: None,
                                    levels: Some(32),
                                })
                                .ok();
                            let frame_id = st.as_ref().and_then(|s| s.frames.first()).map(|f| f.id);
                            let vs = frame_id.and_then(|fid| {
                                client
                                    .dap_variables(&srx_proto::DapVariablesReq {
                                        session_id: sid,
                                        frame_id: fid,
                                        variables_reference: None,
                                    })
                                    .ok()
                            });
                            (st, vs)
                        }
                        _ => (None, None),
                    };
                    Box::new(move |view| match step_res {
                        Ok(resp) => {
                            view.zed_dap.paused = resp.paused;
                            view.zed_dap.active = !resp.terminated;
                            for line in resp.console_lines {
                                view.zed_dap.push_console_line(&line);
                            }
                            if let Some(st) = frames {
                                view.zed_dap.call_stack = st
                                    .frames
                                    .into_iter()
                                    .map(|f| crate::zed_runtime::DapStackFrame {
                                        id: f.id,
                                        name: f.name,
                                        rel_path: f.source_path,
                                        line_1based: f.line as usize,
                                    })
                                    .collect();
                            }
                            if let Some(vs) = vars {
                                view.zed_dap.variables = vs
                                    .variables
                                    .into_iter()
                                    .map(|v| crate::zed_runtime::DapVariable {
                                        name: v.name,
                                        value: v.value,
                                        ty: v.ty,
                                    })
                                    .collect();
                            }
                            view.status_message = if resp.paused {
                                format!("DAP {step_label} completed (paused).")
                            } else if resp.terminated {
                                "DAP session terminated.".to_owned()
                            } else {
                                format!("DAP {step_label} running.")
                            };
                        }
                        Err(err) => {
                            view.zed_dap
                                .push_console_line(&format!("DAP {step_label} failed: {err}"));
                            view.status_message = format!("DAP {step_label} failed: {err}");
                        }
                    })
                });
            } else {
                let pty_cmd = match action {
                    DapStepAction::Continue => "continue\n",
                    DapStepAction::Pause => "\u{0003}",
                    DapStepAction::StepOver => "next\n",
                    DapStepAction::StepInto => "step\n",
                    DapStepAction::StepOut => "finish\n",
                    DapStepAction::Restart => "run\n",
                    DapStepAction::Stop => "quit\n",
                };
                let req = SessionWriteReq {
                    session_id: sid,
                    data_utf8: pty_cmd.to_owned(),
                };
                let _ = self.dispatch_bg_ipc(move || {
                    let _ =
                        DesktopDaemonClient::new(dir).execute(DesktopLiveAction::WriteSession(req));
                    Box::new(|_view| {})
                });
            }
        }
        self.status_message = format!(
            "DAP {label} requested{}.",
            if self.zed_dap.paused {
                " (paused)"
            } else if !self.zed_dap.active {
                " (stopped)"
            } else {
                ""
            }
        );
        Ok(())
    }

    fn launch_zed_debugger_in_terminal(&mut self, label: &str) {
        let cfg = self
            .zed_delta
            .debug_configs
            .iter()
            .find(|c| c.label == label)
            .cloned();
        let stop_on_entry = cfg.as_ref().is_some_and(|c| c.stop_on_entry);
        self.zed_dap.active = true;
        self.zed_dap.paused = stop_on_entry;
        self.zed_dap
            .push_console_line(&format!("Starting debugger target: {label}"));
        self.terminal_drawer_open = true;
        self.mark_region_dirty(PartRegion::TerminalDock);

        if let Some(cfg) = cfg
            && let Some(dir) = self.shell.daemon_state_dir()
        {
            let bad_arg = |s: &str| {
                s.contains("..")
                    || s.chars()
                        .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
            };
            if cfg.adapter.trim().is_empty()
                || bad_arg(&cfg.adapter)
                || cfg.program.as_deref().is_some_and(bad_arg)
            {
                self.zed_dap.active = false;
                self.zed_dap.paused = false;
                self.zed_dap
                    .push_console_line("Refused unsafe debugger adapter or program path.");
                self.status_message =
                    format!("Debugger target '{label}' refused (unsafe path/arg).");
                return;
            }
            let cwd = cfg.cwd.clone().or_else(|| {
                self.workspace
                    .root
                    .as_ref()
                    .map(|p| p.display().to_string())
            });
            let dap_req = srx_proto::DapStartReq {
                adapter: cfg.adapter.clone(),
                adapter_args: Vec::new(),
                program: cfg.program.clone(),
                program_args: cfg.args.clone(),
                cwd: cwd.clone(),
                stop_on_entry: cfg.stop_on_entry,
                attach_pid: None,
            };
            let mut pty_args = Vec::new();
            if let Some(prog) = cfg.program {
                pty_args.push(prog);
            }
            pty_args.extend(cfg.args);
            let pty_req = SessionSpawnReq {
                worktree_id: None,
                cwd,
                program: Some(cfg.adapter),
                args: pty_args,
                cols: Some(120),
                rows: Some(32),
            };
            let dbg_label = label.to_owned();
            self.status_message = format!("Spawning debugger target: {dbg_label}...");
            let _ = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(dir);
                if let Ok(dap_resp) = client.dap_start(&dap_req) {
                    let (frames, vars) = if dap_resp.paused {
                        let st = client
                            .dap_stack_trace(&srx_proto::DapStackTraceReq {
                                session_id: dap_resp.session_id.clone(),
                                thread_id: dap_resp.stopped_thread_id,
                                start_frame: None,
                                levels: Some(32),
                            })
                            .ok();
                        let fid = st.as_ref().and_then(|s| s.frames.first()).map(|f| f.id);
                        let vs = fid.and_then(|frame_id| {
                            client
                                .dap_variables(&srx_proto::DapVariablesReq {
                                    session_id: dap_resp.session_id.clone(),
                                    frame_id,
                                    variables_reference: None,
                                })
                                .ok()
                        });
                        (st, vs)
                    } else {
                        (None, None)
                    };
                    return Box::new(move |view| {
                        let sid = dap_resp.session_id;
                        view.zed_dap.session_id = Some(sid.clone());
                        view.zed_dap.active = true;
                        view.zed_dap.paused = dap_resp.paused;
                        for line in dap_resp.console_lines {
                            view.zed_dap.push_console_line(&line);
                        }
                        if let Some(st) = frames {
                            view.zed_dap.call_stack = st
                                .frames
                                .into_iter()
                                .map(|f| crate::zed_runtime::DapStackFrame {
                                    id: f.id,
                                    name: f.name,
                                    rel_path: f.source_path,
                                    line_1based: f.line as usize,
                                })
                                .collect();
                        }
                        if let Some(vs) = vars {
                            view.zed_dap.variables = vs
                                .variables
                                .into_iter()
                                .map(|v| crate::zed_runtime::DapVariable {
                                    name: v.name,
                                    value: v.value,
                                    ty: v.ty,
                                })
                                .collect();
                        }
                        view.zed_dap.push_console_line(&format!(
                            "Attached structured DAP session {sid} ({}).",
                            dap_resp.adapter
                        ));
                        view.status_message =
                            format!("Debugging '{dbg_label}' via DAP (session {sid}).");
                    });
                }
                let res = client.execute(DesktopLiveAction::SpawnSession(pty_req));
                Box::new(move |view| match res {
                    Ok(DesktopLiveResult::Session(info)) => {
                        let sid = info.session_id;
                        view.selected_session = Some(sid.clone());
                        view.zed_dap.session_id = Some(sid.clone());
                        view.zed_dap
                            .push_console_line(&format!("Attached debugger PTY session {sid}."));
                        view.status_message = format!("Debugging '{dbg_label}' (session {sid}).");
                    }
                    Ok(_) => {}
                    Err(err) => {
                        view.zed_dap.active = false;
                        view.zed_dap.paused = false;
                        view.zed_dap
                            .push_console_line(&format!("Debugger launch failed: {err}"));
                        view.status_message =
                            format!("Debugger '{dbg_label}' launch failed: {err}");
                    }
                })
            });
        } else {
            self.status_message = format!("Started debugger target: {label}.");
        }
    }
}

fn lsp_lang_and_command(rel_path: &str) -> (&'static str, &'static str, &'static [&'static str]) {
    if rel_path.ends_with(".rs") {
        ("rust", "rust-analyzer", &[])
    } else if rel_path.ends_with(".py") {
        ("python", "pyright-langserver", &["--stdio"])
    } else if rel_path.ends_with(".ts")
        || rel_path.ends_with(".tsx")
        || rel_path.ends_with(".js")
        || rel_path.ends_with(".jsx")
    {
        ("typescript", "typescript-language-server", &["--stdio"])
    } else if rel_path.ends_with(".go") {
        ("go", "gopls", &[])
    } else {
        ("plaintext", "rust-analyzer", &[])
    }
}

fn active_ident_at_cursor(line: &str, col: usize) -> String {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return String::new();
    }
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let idx = col.min(chars.len().saturating_sub(1));
    let start_idx = if is_ident(chars[idx]) {
        idx
    } else if idx > 0 && is_ident(chars[idx - 1]) {
        idx - 1
    } else {
        return String::new();
    };
    let mut lo = start_idx;
    while lo > 0 && is_ident(chars[lo - 1]) {
        lo -= 1;
    }
    let mut hi = start_idx + 1;
    while hi < chars.len() && is_ident(chars[hi]) {
        hi += 1;
    }
    chars[lo..hi].iter().collect()
}

fn find_local_definition_line(text: &str, ident: &str) -> Option<usize> {
    let prefixes = [
        "fn ",
        "pub fn ",
        "async fn ",
        "pub async fn ",
        "struct ",
        "pub struct ",
        "enum ",
        "pub enum ",
        "trait ",
        "pub trait ",
        "def ",
        "function ",
        "class ",
    ];
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        for p in prefixes {
            if let Some(rest) = trimmed.strip_prefix(p) {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if name == ident {
                    return Some(idx);
                }
            }
        }
    }
    None
}

fn collect_workspace_source_texts(
    workspace: &crate::workspace::WorkspaceWorkbenchState,
) -> Vec<(String, String)> {
    const MAX_SCANNED_FILES: usize = 64;
    const MAX_FILE_BYTES: u64 = 256 * 1024;
    let mut seen_paths = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    if let Some(doc) = workspace.active_doc.as_ref() {
        let text = doc
            .buffer
            .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
            .unwrap_or_default();
        seen_paths.insert(doc.rel_path.clone());
        out.push((doc.rel_path.clone(), text));
    }
    for (rel, doc) in &workspace.open_docs {
        if !seen_paths.insert(rel.clone()) {
            continue;
        }
        let text = doc
            .buffer
            .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
            .unwrap_or_default();
        out.push((rel.clone(), text));
    }
    if let Some(root) = workspace.root.as_ref() {
        let mut stack = vec![root.clone()];
        let mut scanned = 0usize;
        while let Some(dir) = stack.pop() {
            if scanned >= MAX_SCANNED_FILES {
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if scanned >= MAX_SCANNED_FILES {
                    break;
                }
                let path = entry.path();
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if ft.is_dir() {
                    if matches!(name_str.as_ref(), ".git" | "target" | "node_modules") {
                        continue;
                    }
                    stack.push(path);
                    continue;
                }
                if !ft.is_file() {
                    continue;
                }
                let Ok(rel_buf) = path.strip_prefix(root) else {
                    continue;
                };
                let rel = rel_buf.to_string_lossy().replace('\\', "/");
                if crate::workspace::is_protected_write_path_for_human(&rel)
                    || seen_paths.contains(&rel)
                {
                    continue;
                }
                let Ok(bytes) =
                    srx_sys::read_regular_file_capped(&path, MAX_FILE_BYTES, "workspace file")
                else {
                    continue;
                };
                let Ok(text) = std::str::from_utf8(&bytes) else {
                    continue;
                };
                scanned = scanned.saturating_add(1);
                seen_paths.insert(rel.clone());
                out.push((rel, text.to_owned()));
            }
        }
    }
    out
}

fn fn_name_from_line(trimmed: &str) -> Option<String> {
    for prefix in [
        "pub async fn ",
        "async fn ",
        "pub fn ",
        "fn ",
        "def ",
        "export async function ",
        "export function ",
        "async function ",
        "function ",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

fn collect_call_hierarchy(
    workspace: &crate::workspace::WorkspaceWorkbenchState,
    target: &str,
) -> Vec<crate::ide::LspHierarchyNode> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let mut push = |name: String, detail: &str, path: &str, line: u32, depth: u16| {
        if out.len() >= crate::ide::MAX_LSP_OVERLAY_ITEMS {
            return;
        }
        let key = (path.to_owned(), line, name.clone(), detail.to_owned());
        if seen.insert(key) {
            out.push(crate::ide::LspHierarchyNode {
                name,
                detail: Some(detail.to_owned()),
                path: path.to_owned(),
                line,
                depth,
            });
        }
    };
    let call_pat = format!("{target}(");
    for (rel, text) in collect_workspace_source_texts(workspace) {
        let lines: Vec<&str> = text.lines().collect();
        let mut enclosing: Option<String> = None;
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim_start();
            let line_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
            if let Some(name) = fn_name_from_line(trimmed) {
                if name == target {
                    push(name.clone(), "definition", &rel, line_u32, 0);
                    let end_idx = lines.len().min(idx.saturating_add(40));
                    for (sub_idx, body_line) in lines.iter().enumerate().take(end_idx).skip(idx + 1)
                    {
                        if *body_line == "}" {
                            break;
                        }
                        let sub_u32 = u32::try_from(sub_idx).unwrap_or(u32::MAX);
                        let bytes = body_line.as_bytes();
                        let mut pos = 0usize;
                        while let Some(paren) = body_line[pos..].find('(') {
                            let paren_idx = pos + paren;
                            let mut start = paren_idx;
                            while start > 0
                                && (bytes[start - 1].is_ascii_alphanumeric()
                                    || bytes[start - 1] == b'_')
                            {
                                start -= 1;
                            }
                            let callee = &body_line[start..paren_idx];
                            if !callee.is_empty()
                                && callee != target
                                && !matches!(
                                    callee,
                                    "if" | "for"
                                        | "while"
                                        | "match"
                                        | "return"
                                        | "Some"
                                        | "Ok"
                                        | "Err"
                                        | "vec"
                                        | "format"
                                        | "println"
                                )
                            {
                                push(callee.to_owned(), "callee", &rel, sub_u32, 1);
                            }
                            pos = paren_idx.saturating_add(1);
                        }
                    }
                }
                enclosing = Some(name);
                continue;
            }
            if contains_whole_word(line, target) && line.contains(&call_pat) {
                let caller = enclosing.clone().unwrap_or_else(|| rel.clone());
                push(caller, "caller", &rel, line_u32, 1);
            }
        }
    }
    out
}

fn collect_type_hierarchy(
    workspace: &crate::workspace::WorkspaceWorkbenchState,
    target: &str,
) -> Vec<crate::ide::LspHierarchyNode> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let mut push = |name: String, detail: &str, path: &str, line: u32, depth: u16| {
        if out.len() >= crate::ide::MAX_LSP_OVERLAY_ITEMS {
            return;
        }
        let key = (path.to_owned(), line, name.clone(), detail.to_owned());
        if seen.insert(key) {
            out.push(crate::ide::LspHierarchyNode {
                name,
                detail: Some(detail.to_owned()),
                path: path.to_owned(),
                line,
                depth,
            });
        }
    };
    let take_ident = |s: &str| -> String {
        s.trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect()
    };
    for (rel, text) in collect_workspace_source_texts(workspace) {
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            let line_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
            for prefix in [
                "pub struct ",
                "struct ",
                "pub enum ",
                "enum ",
                "pub trait ",
                "trait ",
                "export interface ",
                "interface ",
                "class ",
            ] {
                if let Some(rest) = trimmed.strip_prefix(prefix)
                    && take_ident(rest) == target
                {
                    push(target.to_owned(), "type", &rel, line_u32, 0);
                }
            }
            if let Some(rest) = trimmed.strip_prefix("impl ") {
                let header = rest.split('{').next().unwrap_or(rest).trim();
                if let Some((trait_part, for_part)) = header.split_once(" for ") {
                    let trait_name = take_ident(trait_part);
                    let type_name = take_ident(for_part);
                    if trait_name == target && !type_name.is_empty() {
                        push(type_name, "implementor", &rel, line_u32, 1);
                    } else if type_name == target && !trait_name.is_empty() {
                        push(trait_name, "impl", &rel, line_u32, 1);
                    }
                } else if take_ident(header) == target {
                    push(target.to_owned(), "impl", &rel, line_u32, 1);
                }
            }
            for kw in [" extends ", " implements "] {
                if let Some((lhs, rhs)) = trimmed.split_once(kw)
                    && take_ident(rhs) == target
                {
                    let sub = lhs.split_whitespace().last().unwrap_or(target).to_owned();
                    push(sub, "subtype", &rel, line_u32, 1);
                }
            }
        }
    }
    out
}

fn collect_offline_workspace_symbols(
    workspace: &crate::workspace::WorkspaceWorkbenchState,
    query: &str,
) -> Vec<crate::ide::LspOverlaySymbol> {
    const MAX_SCANNED_FILES: usize = 64;
    const MAX_FILE_BYTES: u64 = 256 * 1024;
    let needle = query.to_ascii_lowercase();
    let mut seen_paths = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let push_filtered = |out: &mut Vec<crate::ide::LspOverlaySymbol>, rel: &str, text: &str| {
        for sym in collect_local_symbols(rel, text) {
            if !needle.is_empty() && !sym.name.to_ascii_lowercase().contains(&needle) {
                continue;
            }
            if out.len() >= crate::ide::MAX_LSP_OVERLAY_ITEMS {
                break;
            }
            out.push(sym);
        }
    };

    if let Some(doc) = workspace.active_doc.as_ref() {
        let text = doc
            .buffer
            .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
            .unwrap_or_default();
        seen_paths.insert(doc.rel_path.clone());
        push_filtered(&mut out, &doc.rel_path, &text);
    }
    for (rel, doc) in &workspace.open_docs {
        if out.len() >= crate::ide::MAX_LSP_OVERLAY_ITEMS {
            break;
        }
        if !seen_paths.insert(rel.clone()) {
            continue;
        }
        let text = doc
            .buffer
            .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
            .unwrap_or_default();
        push_filtered(&mut out, rel, &text);
    }
    if let Some(root) = workspace.root.as_ref()
        && out.len() < crate::ide::MAX_LSP_OVERLAY_ITEMS
    {
        let mut stack = vec![root.clone()];
        let mut scanned = 0usize;
        while let Some(dir) = stack.pop() {
            if scanned >= MAX_SCANNED_FILES || out.len() >= crate::ide::MAX_LSP_OVERLAY_ITEMS {
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if scanned >= MAX_SCANNED_FILES || out.len() >= crate::ide::MAX_LSP_OVERLAY_ITEMS {
                    break;
                }
                let path = entry.path();
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if ft.is_dir() {
                    if matches!(name_str.as_ref(), ".git" | "target" | "node_modules") {
                        continue;
                    }
                    stack.push(path);
                    continue;
                }
                if !ft.is_file() {
                    continue;
                }
                let Ok(rel_buf) = path.strip_prefix(root) else {
                    continue;
                };
                let rel = rel_buf.to_string_lossy().replace('\\', "/");
                if crate::workspace::is_protected_write_path_for_human(&rel)
                    || seen_paths.contains(&rel)
                {
                    continue;
                }
                let Ok(bytes) =
                    srx_sys::read_regular_file_capped(&path, MAX_FILE_BYTES, "workspace file")
                else {
                    continue;
                };
                let Ok(text) = std::str::from_utf8(&bytes) else {
                    continue;
                };
                scanned = scanned.saturating_add(1);
                seen_paths.insert(rel.clone());
                push_filtered(&mut out, &rel, text);
            }
        }
    }
    out
}

fn collect_local_symbols(rel_path: &str, text: &str) -> Vec<crate::ide::LspOverlaySymbol> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        for (prefix, kind) in [
            ("pub async fn ", "function"),
            ("async fn ", "function"),
            ("pub fn ", "function"),
            ("fn ", "function"),
            ("pub struct ", "struct"),
            ("struct ", "struct"),
            ("pub enum ", "enum"),
            ("enum ", "enum"),
            ("pub trait ", "interface"),
            ("trait ", "interface"),
            ("def ", "function"),
            ("function ", "function"),
            ("class ", "class"),
        ] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    out.push(crate::ide::LspOverlaySymbol {
                        name,
                        kind: kind.to_owned(),
                        path: rel_path.to_owned(),
                        line: u32::try_from(idx).unwrap_or(u32::MAX),
                    });
                }
                break;
            }
        }
        if out.len() >= 256 {
            break;
        }
    }
    out
}

fn collect_local_completions(text: &str, prefix: &str) -> Vec<crate::ide::LspOverlayCompletion> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut flush = |word: &mut String| -> bool {
        if word.len() >= 2
            && (prefix.is_empty() || word.starts_with(prefix))
            && seen.insert(word.clone())
        {
            out.push(crate::ide::LspOverlayCompletion {
                label: word.clone(),
                insert_text: word.clone(),
                detail: Some("local".to_owned()),
            });
        }
        word.clear();
        out.len() >= 64
    };
    let mut full = false;
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else if flush(&mut cur) {
            full = true;
            break;
        }
    }
    if !full {
        let _ = flush(&mut cur);
    }
    out
}

fn trim_trailing_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for chunk in text.split_inclusive('\n') {
        if let Some(body) = chunk.strip_suffix('\n') {
            let trimmed = body.trim_end_matches([' ', '\t']);
            out.push_str(trimmed);
            out.push('\n');
        } else {
            out.push_str(chunk.trim_end_matches([' ', '\t']));
        }
    }
    out
}

impl SharbhDesktopView {
    /// Validates all target URIs fail-closed and applies multi-file LSP workspace edits.
    ///
    /// Returns `(total_edits_applied, files_touched)`.
    pub(crate) fn apply_lsp_workspace_edits(
        &mut self,
        files: Vec<srx_proto::LspFileEditsDto>,
    ) -> Result<(usize, usize), SurfaceError> {
        self.apply_lsp_workspace_edits_guarded(files, None)
    }

    /// As [`Self::apply_lsp_workspace_edits`], but refuses to apply anything when `snapshot` is
    /// present and any file the reply touches changed since the request. A rename in half of the
    /// files is worse than none.
    pub(crate) fn apply_lsp_workspace_edits_guarded(
        &mut self,
        files: Vec<srx_proto::LspFileEditsDto>,
        snapshot: Option<&std::collections::BTreeMap<String, [u8; 32]>>,
    ) -> Result<(usize, usize), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if let Some(snapshot) = snapshot
            && !self.lsp_workspace_edits_match_guard(snapshot, &files)
        {
            return Err(SurfaceError::Platform(
                "a document changed since the request; applied nothing".to_owned(),
            ));
        }
        let active_rel = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone());
        let ws_root = self.workspace.root.clone();

        // Phase 1: Validate every file URI and protected path before mutating any buffer.
        let mut validated = Vec::with_capacity(files.len());
        for file in files {
            let target_rel = if let Some(root) = ws_root.as_ref()
                && let Some(rel) = rel_path_from_workspace_file_uri(root, &file.uri)
            {
                rel
            } else if let Some(rel) = active_rel.as_deref()
                && file.uri == format!("file://{rel}")
            {
                rel.to_owned()
            } else {
                return Err(SurfaceError::Platform(
                    "blocked workspace edit outside workspace root".to_owned(),
                ));
            };
            if crate::workspace::is_protected_write_path_for_human(&target_rel) {
                return Err(SurfaceError::Platform(format!(
                    "blocked workspace edit to protected path '{target_rel}'"
                )));
            }
            validated.push((target_rel, file.edits));
        }

        // Phase 2: Apply edits across active, open, or newly opened workspace documents.
        let mut total_edits = 0usize;
        let mut touched_files = std::collections::BTreeSet::new();
        let mut active_touched = false;
        for (target_rel, edits) in validated {
            if edits.is_empty() {
                continue;
            }
            let applied = if active_rel.as_deref() == Some(target_rel.as_str()) {
                let n = self
                    .workspace
                    .active_doc
                    .as_mut()
                    .map_or(0, |doc| apply_lsp_text_edits(doc, &edits));
                if n > 0 {
                    active_touched = true;
                }
                n
            } else if let Some(doc) = self.workspace.open_docs.get_mut(&target_rel) {
                apply_lsp_text_edits(doc, &edits)
            } else if let Some(root) = ws_root.as_ref() {
                let mut doc = crate::workspace::EditorDocument::open_confined(root, &target_rel)?;
                let n = apply_lsp_text_edits(&mut doc, &edits);
                if n > 0 {
                    self.workspace.open_docs.insert(target_rel.clone(), doc);
                }
                n
            } else {
                0
            };
            if applied > 0 {
                total_edits = total_edits.saturating_add(applied);
                touched_files.insert(target_rel);
            }
        }
        if active_touched {
            self.workspace.sync_active_doc_into_map();
            self.lsp_sync_active_doc();
        }
        Ok((total_edits, touched_files.len()))
    }

    /// Switches the active Delta virtual worktree by ID and syncs with `srxd`.
    pub fn switch_delta_worktree_by_id(&mut self, worktree_id: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.zed_delta.switch_virtual_worktree(worktree_id, false)?;
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let wt_id = worktree_id.to_owned();
            let _ = self.dispatch_bg_ipc(move || {
                let _ = crate::daemon::DesktopDaemonClient::new(sd)
                    .delta_switch_worktree(&srx_proto::DeltaSwitchReq { worktree_id: wt_id });
                Box::new(|_| {})
            });
        }
        self.status_message = format!("Switched virtual worktree to {worktree_id}.");
        Ok(())
    }

    /// Resolves a Delta review comment by ID and syncs with `srxd`.
    pub fn resolve_delta_comment_by_id(&mut self, comment_id: u64) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let meta = self
            .zed_delta
            .comments()
            .iter()
            .find(|c| c.id == comment_id)
            .map(|c| {
                (
                    c.thread_id.clone(),
                    c.file_path.clone(),
                    c.line_1based,
                    c.author.clone(),
                    c.body.clone(),
                )
            });
        self.zed_delta.resolve_comment(comment_id, true, false)?;
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir()
            && let Some((thread_id, file_path, line_1based, author, body)) = meta
        {
            let _ = self.dispatch_bg_ipc(move || {
                let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_comment(
                    &srx_proto::DeltaCommentReq {
                        action: "resolve".to_owned(),
                        comment_id: Some(comment_id),
                        thread_id,
                        file_path,
                        line_1based,
                        op_id: 0,
                        author,
                        body,
                        resolved: true,
                    },
                );
                Box::new(|_| {})
            });
        }
        self.status_message = format!("Resolved review comment #{comment_id}.");
        Ok(())
    }

    /// Reopens a resolved Delta review comment by ID and syncs with `srxd`.
    pub fn reopen_delta_comment_by_id(&mut self, comment_id: u64) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let meta = self
            .zed_delta
            .comments()
            .iter()
            .find(|c| c.id == comment_id)
            .map(|c| {
                (
                    c.thread_id.clone(),
                    c.file_path.clone(),
                    c.line_1based,
                    c.author.clone(),
                    c.body.clone(),
                )
            });
        self.zed_delta.reopen_comment(comment_id, false)?;
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir()
            && let Some((thread_id, file_path, line_1based, author, body)) = meta
        {
            let _ = self.dispatch_bg_ipc(move || {
                let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_comment(
                    &srx_proto::DeltaCommentReq {
                        action: "reopen".to_owned(),
                        comment_id: Some(comment_id),
                        thread_id,
                        file_path,
                        line_1based,
                        op_id: 0,
                        author,
                        body,
                        resolved: false,
                    },
                );
                Box::new(|_| {})
            });
        }
        self.status_message = format!("Reopened review comment #{comment_id}.");
        Ok(())
    }

    /// Revokes explicit workspace trust in both the Delta workbench and desktop shell.
    pub fn revoke_zed_workspace_trust(&mut self) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        self.zed_delta.revoke_workspace_trust(kiosk)?;
        self.shell.set_workspace_trusted(false);
        self.status_message = "Revoked workspace trust.".to_owned();
        Ok(())
    }

    /// Forks a named virtual worktree from the active worktree head and syncs with `srxd`.
    pub fn fork_delta_worktree_named(&mut self, name: &str) -> Result<String, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let id = self.zed_delta.fork_virtual_worktree(name, kiosk)?;
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let from_op_id = self
                .zed_delta
                .worktrees()
                .get(&id)
                .map_or(0, |wt| wt.base_op_id);
            let thread_id = self.zed_delta.active_thread_id.clone();
            let owned_name = name.to_owned();
            let _ = self.dispatch_bg_ipc(move || {
                let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_fork_worktree(
                    &srx_proto::DeltaForkReq {
                        name: owned_name,
                        from_op_id,
                        thread_id,
                    },
                );
                Box::new(|_| {})
            });
        }
        self.status_message = format!("Forked virtual worktree {id}.");
        Ok(id)
    }

    /// Deletes a non-main virtual worktree by ID.
    pub fn delete_delta_worktree_by_id(&mut self, worktree_id: &str) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        self.zed_delta.delete_virtual_worktree(worktree_id, kiosk)?;
        self.status_message = format!(
            "Deleted virtual worktree {worktree_id} (active: {}).",
            self.zed_delta.active_worktree_id
        );
        Ok(())
    }

    /// Rewinds the active virtual worktree to `target_op_id` and syncs with `srxd`.
    pub fn rewind_delta_worktree_to_op(&mut self, target_op_id: u64) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        self.zed_delta.rewind_active_worktree(target_op_id, kiosk)?;
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let worktree_id = self.zed_delta.active_worktree_id.clone();
            let _ = self.dispatch_bg_ipc(move || {
                let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_rewind(
                    &srx_proto::DeltaRewindReq {
                        worktree_id,
                        target_op_id,
                    },
                );
                Box::new(|_| {})
            });
        }
        self.status_message = format!(
            "Rewound virtual worktree {} to op #{target_op_id}.",
            self.zed_delta.active_worktree_id
        );
        Ok(())
    }

    /// Evaluates whether the active Zed Agent Panel profile permits calling `tool_name`.
    pub fn authorize_zed_agent_tool(
        &self,
        tool_name: &str,
        mutating: bool,
    ) -> Result<srx_policy::PolicyVerdict, SurfaceError> {
        self.zed_agent
            .authorize_tool_call(tool_name, mutating, self.shell.is_kiosk_tv())
    }

    /// Sets the active Zed Agent Panel profile by name (`write`, `ask`, or `minimal`).
    pub fn set_zed_agent_profile_by_name(
        &mut self,
        raw: &str,
    ) -> Result<crate::zed_ai::AgentProfileKind, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let profile = crate::zed_ai::AgentProfileKind::parse_label(raw).ok_or_else(|| {
            SurfaceError::Platform(format!(
                "unknown agent profile '{raw}': expected write, ask, or minimal"
            ))
        })?;
        self.zed_agent.set_profile(profile, kiosk)?;
        self.oc.agent_profile = profile;
        self.status_message = format!("Agent Panel profile: {}.", profile.label());
        Ok(profile)
    }

    /// Clears the Zed Agent Panel transcript ring.
    pub fn clear_zed_agent_transcript(&mut self) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        self.zed_agent.clear_transcript(kiosk)?;
        self.status_message = "Cleared Agent Panel transcript.".to_owned();
        Ok(())
    }

    /// Appends a user note with parsed `@` context mentions to the Agent Panel transcript.
    pub fn append_zed_agent_note(&mut self, raw_note: &str) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let trimmed = raw_note.trim();
        let note = if trimmed.is_empty() {
            "Check active document".to_owned()
        } else {
            crate::zed_runtime::sanitize_runtime_output(
                trimmed,
                crate::zed_ai::MAX_AGENT_MESSAGE_BYTES,
            )
        };
        let mut mentions = crate::zed_ai::parse_context_mentions(&note);
        if let Some(doc) = self.workspace.active_doc.as_ref() {
            let active_mention = crate::zed_ai::ContextMention::File(doc.rel_path.clone());
            if !mentions.contains(&active_mention)
                && mentions.len() < crate::zed_ai::MAX_AGENT_MESSAGE_MENTIONS
            {
                mentions.push(active_mention);
            }
        }
        self.zed_agent.push_message("user", note, mentions, kiosk)?;
        let count = self.zed_agent.transcript().len();
        self.status_message = format!("Agent transcript entries: {count}.");
        Ok(count)
    }

    /// Starts the selection-scoped Inline Assistant draft using `custom_prompt` or editor input.
    pub fn start_inline_assistant_with_prompt(
        &mut self,
        custom_prompt: Option<&str>,
    ) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(doc) = self.workspace.active_doc.as_ref() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let primary_sel = doc
            .cursors
            .selections
            .get(doc.cursors.primary)
            .filter(|s| !s.is_empty());
        let (start_byte, end_byte) = if let Some(sel) = primary_sel {
            let s_ch = srx_editor::CharOffset(sel.anchor.0.min(sel.head.0));
            let e_ch = srx_editor::CharOffset(sel.anchor.0.max(sel.head.0));
            let s_b = doc
                .buffer
                .char_to_byte(s_ch)
                .unwrap_or(srx_editor::ByteOffset(0))
                .0 as usize;
            let e_b = doc
                .buffer
                .char_to_byte(e_ch)
                .unwrap_or(srx_editor::ByteOffset(0))
                .0 as usize;
            (s_b.min(e_b), s_b.max(e_b))
        } else if let Some(range) = doc.buffer.line_byte_range(doc.cursor_line as u64) {
            (range.start.0 as usize, range.end.0 as usize)
        } else {
            (0, 0)
        };
        let selected = doc
            .buffer
            .slice_utf8(
                srx_editor::ByteOffset(start_byte as u64)..srx_editor::ByteOffset(end_byte as u64),
            )
            .unwrap_or_default();
        let rev = doc.buffer.rev();
        let raw_prompt = custom_prompt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let buf = self.editor_line_buf.trim();
                (!buf.is_empty()).then_some(buf)
            })
            .unwrap_or("Refactor active line");
        let prompt = crate::zed_runtime::sanitize_runtime_output(raw_prompt, 256);
        let proposed = propose_inline_assistant_transform(&selected, &prompt, 1);
        self.zed_inline
            .start(prompt.clone(), rev, start_byte, end_byte, proposed, kiosk)?;
        self.mark_region_dirty(PartRegion::MainStage);
        self.status_message = format!("Inline Assistant ready (gen 1): {prompt}");
        Ok(())
    }

    /// Records a local history snapshot for the active document.
    pub fn record_local_history_snapshot(
        &mut self,
        label: Option<&str>,
    ) -> Result<Option<u64>, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some((rel_path, current_text)) = self.workspace.active_doc.as_ref().map(|d| {
            let text = d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .unwrap_or_default();
            (d.rel_path.clone(), text)
        }) else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let mut used_editor_buf = false;
        let effective_label = match label.map(str::trim).filter(|s| !s.is_empty()) {
            Some(l) => l.to_owned(),
            None => {
                let raw = self.editor_line_buf.trim();
                if raw.is_empty() {
                    "manual snapshot".to_owned()
                } else {
                    used_editor_buf = true;
                    raw.to_owned()
                }
            }
        };
        let snap_id = self
            .shell
            .ide_mut()
            .buffers
            .entry(rel_path.clone())
            .or_insert_with(|| crate::ide::IdeBufferSession::new(rel_path.clone(), &current_text))
            .record_snapshot_text(effective_label, &current_text);
        if used_editor_buf {
            self.editor_line_buf.clear();
        }
        self.status_message = match snap_id {
            Some(id) => format!("Recorded local snapshot #{id} for {rel_path}."),
            None => "Snapshot skipped: buffer unchanged since last snapshot.".to_owned(),
        };
        Ok(snap_id)
    }

    /// Restores the active document from a local history snapshot ID.
    pub fn restore_local_history_snapshot(&mut self, snapshot_id: u64) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(rel_path) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let Some(restored) = self
            .shell
            .ide_mut()
            .buffers
            .get_mut(&rel_path)
            .and_then(|b| b.restore_snapshot(snapshot_id))
        else {
            return Err(SurfaceError::Platform(format!(
                "local history snapshot #{snapshot_id} not found"
            )));
        };
        let ln = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.record_change("editor.restore_snapshot", |doc| {
                doc.buffer = srx_editor::RopeBuffer::from_str(&restored);
            });
            doc.cursor_line = doc.cursor_line.min(doc.line_count().saturating_sub(1));
            doc.cursor_line.saturating_add(1)
        } else {
            1
        };
        let _ = self.zed_collab.on_local_edit();
        let author = UiDeltaAuthor::Human("local-peer".to_owned());
        let summary = format!("Restored local snapshot #{snapshot_id}");
        let _ =
            self.zed_delta
                .record_edit_op(author.clone(), &rel_path, ln, ln, 0, &summary, false);
        self.sync_delta_record_op(&author, &rel_path, ln, ln, 0, &summary);
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Restored local snapshot #{snapshot_id} for {rel_path}.");
        Ok(())
    }

    /// Spawns a specific Zed workspace task by exact label (trust-gated).
    pub fn run_zed_task_by_label(&mut self, label: &str) -> Result<(), SurfaceError> {
        let spawned = self
            .zed_delta
            .spawn_task(Some(label), self.shell.is_kiosk_tv())?;
        self.launch_zed_task_in_terminal(&spawned);
        Ok(())
    }

    /// Starts a specific Zed debug configuration by exact label (trust-gated).
    pub fn start_zed_debug_by_label(&mut self, label: &str) -> Result<(), SurfaceError> {
        let started = self
            .zed_delta
            .start_debug_config(Some(label), self.shell.is_kiosk_tv())?;
        self.launch_zed_debugger_in_terminal(&started);
        Ok(())
    }

    /// Toggles `MultiDiffToggle` between `SingleFile` and `MultiFile` and updates selected files.
    pub fn toggle_multi_file_diff_layout(&mut self) -> crate::ide::DiffViewLayout {
        let next = self.shell.ide_mut().multi_diff.toggle();
        let selected: Vec<String> = match next {
            crate::ide::DiffViewLayout::MultiFile => {
                let mut seen = Vec::new();
                for h in &self.shell.diff_review.hunks {
                    if !seen.contains(&h.path) {
                        seen.push(h.path.clone());
                    }
                }
                seen
            }
            crate::ide::DiffViewLayout::SingleFile => self
                .workspace
                .active_doc
                .as_ref()
                .map(|d| vec![d.rel_path.clone()])
                .or_else(|| {
                    self.shell
                        .diff_review
                        .hunks
                        .first()
                        .map(|h| vec![h.path.clone()])
                })
                .unwrap_or_default(),
        };
        let count = selected.len();
        self.shell.ide_mut().multi_diff.selected_files = selected;
        self.status_message = match next {
            crate::ide::DiffViewLayout::MultiFile => {
                format!("Diff layout: Multi-File ({count} file(s)).")
            }
            crate::ide::DiffViewLayout::SingleFile => "Diff layout: Single-File.".to_owned(),
        };
        next
    }

    /// Rebuilds the active document's unified timeline from `zed_delta` ops and local history.
    pub fn refresh_active_file_timeline(&mut self) -> Result<usize, SurfaceError> {
        let Some(rel_path) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let git_entries: Vec<crate::ide::TimelineEntry> = self
            .zed_delta
            .ops()
            .iter()
            .rev()
            .filter(|op| op.file_path == rel_path)
            .map(|op| crate::ide::TimelineEntry {
                id: format!("delta:{}", op.op_id),
                source: crate::ide::TimelineSource::GitCommit,
                label: format!("{} ({})", op.summary, op.change_id_hex),
                content: format!(
                    "{}:{}-{} {}",
                    op.file_path, op.line_start, op.line_end, op.summary
                ),
            })
            .collect();
        let local_history = self
            .shell
            .ide()
            .buffers
            .get(&rel_path)
            .map(|b| b.local_history.clone())
            .unwrap_or_default();
        self.shell
            .ide_mut()
            .timeline
            .rebuild(git_entries, &local_history);
        let count = self.shell.ide().timeline.entries().len();
        self.status_message = format!("File timeline refreshed: {count} entry(s) for {rel_path}.");
        Ok(count)
    }

    /// Filters the SCM commit graph by `query` (OID, message, author, or ref).
    pub fn filter_scm_commit_graph(&mut self, query: &str) -> usize {
        self.shell.ide_mut().scm_graph.set_filter(query);
        let vis = self.shell.ide().scm_graph.visible_commits().len();
        let trimmed = query.trim();
        self.status_message = if trimmed.is_empty() {
            format!("SCM graph filter cleared ({vis} commit(s)).")
        } else {
            format!("SCM graph filter '{trimmed}': {vis} commit(s).")
        };
        vis
    }

    /// Cycles focus across split panes and syncs `active_doc` to the pane's active tab (read-only).
    pub fn focus_split_pane_delta(&mut self, forward: bool) -> Result<u64, SurfaceError> {
        let mut ids = Vec::new();
        self.workspace.splits.root.leaf_ids(&mut ids);
        if ids.is_empty() {
            return Err(SurfaceError::Platform(
                "no split panes available".to_owned(),
            ));
        }
        let cur_idx = ids
            .iter()
            .position(|&id| id == self.workspace.splits.focused_pane_id)
            .unwrap_or(0);
        let next_idx = if forward {
            (cur_idx + 1) % ids.len()
        } else {
            (cur_idx + ids.len() - 1) % ids.len()
        };
        let target_id = ids[next_idx];
        self.workspace.splits.focus_pane(target_id);
        if let Some(tab_path) = self
            .workspace
            .splits
            .focused_pane()
            .and_then(|p| p.active())
            .map(|t| t.rel_path.clone())
            && !tab_path.is_empty()
            && self
                .workspace
                .active_doc
                .as_ref()
                .is_none_or(|d| d.rel_path != tab_path)
        {
            let _ = self.open_workspace_file(&tab_path);
        }
        self.status_message = format!(
            "Focused pane #{target_id} ({}/{}).",
            next_idx + 1,
            ids.len()
        );
        Ok(target_id)
    }

    /// Jumps to the next or previous unresolved merge conflict in the active document (read-only).
    pub fn jump_to_merge_conflict(&mut self, forward: bool) -> Result<(), SurfaceError> {
        let Some((rel_path, cur_line, full_text)) = self.workspace.active_doc.as_ref().map(|d| {
            let text = d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .unwrap_or_default();
            (d.rel_path.clone(), d.cursor_line, text)
        }) else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let mut conflicts = self
            .shell
            .ide()
            .buffers
            .get(&rel_path)
            .map(|b| b.unresolved_conflict_lines())
            .unwrap_or_default();
        if conflicts.is_empty() {
            conflicts = full_text
                .lines()
                .enumerate()
                .filter(|(_, line)| line.starts_with("<<<<<<<"))
                .enumerate()
                .map(|(i, (ln, _))| (u32::try_from(i.saturating_add(1)).unwrap_or(u32::MAX), ln))
                .collect();
        }
        if conflicts.is_empty() {
            self.status_message = "No unresolved merge conflicts.".to_owned();
            return Ok(());
        }
        let target_idx = if forward {
            conflicts
                .iter()
                .position(|&(_, ln)| ln > cur_line)
                .unwrap_or(0)
        } else {
            conflicts
                .iter()
                .rposition(|&(_, ln)| ln < cur_line)
                .unwrap_or(conflicts.len() - 1)
        };
        let (cid, target_line) = conflicts[target_idx];
        self.select_editor_line(target_line)?;
        self.status_message = format!(
            "Merge conflict {}/{} (#{cid}) at {rel_path}:{}.",
            target_idx + 1,
            conflicts.len(),
            target_line + 1
        );
        Ok(())
    }

    /// Jumps to the next or previous Git Quick Diff hunk in the active document (read-only).
    pub fn jump_to_git_hunk(&mut self, forward: bool) -> Result<(), SurfaceError> {
        let Some((rel_path, cur_line_1based)) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| (d.rel_path.clone(), d.cursor_line.saturating_add(1)))
        else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let hunk_starts = self
            .shell
            .ide()
            .buffers
            .get(&rel_path)
            .map(|b| b.quick_diff.hunk_start_lines())
            .unwrap_or_default();
        if hunk_starts.is_empty() {
            self.status_message = "No Git diff hunks in active document.".to_owned();
            return Ok(());
        }
        let cur = u32::try_from(cur_line_1based).unwrap_or(u32::MAX);
        let target_idx = if forward {
            hunk_starts.iter().position(|&ln| ln > cur).unwrap_or(0)
        } else {
            hunk_starts
                .iter()
                .rposition(|&ln| ln < cur)
                .unwrap_or(hunk_starts.len() - 1)
        };
        let target_1based = hunk_starts[target_idx];
        self.select_editor_line(target_1based.saturating_sub(1) as usize)?;
        self.status_message = format!(
            "Git hunk {}/{} at {rel_path}:{target_1based}.",
            target_idx + 1,
            hunk_starts.len()
        );
        Ok(())
    }

    /// Reverts the single Git Quick Diff hunk at the active cursor line.
    pub fn revert_git_hunk_at_cursor(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some((rel_path, line_1based, current_text)) =
            self.workspace.active_doc.as_ref().map(|d| {
                let text = d
                    .buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .unwrap_or_default();
                (d.rel_path.clone(), d.cursor_line.saturating_add(1), text)
            })
        else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let Some(reverted) = self
            .shell
            .ide_mut()
            .buffers
            .get_mut(&rel_path)
            .and_then(|b| b.revert_hunk_at_line(&current_text, line_1based))
        else {
            return Err(SurfaceError::Platform(format!(
                "no Git hunk at {rel_path}:{line_1based}"
            )));
        };
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.record_change("editor.revert_hunk", |doc| {
                doc.buffer = srx_editor::RopeBuffer::from_str(&reverted);
            });
            doc.dirty = self
                .shell
                .ide()
                .buffers
                .get(&rel_path)
                .is_some_and(|b| b.base_snapshot() != reverted);
            doc.cursor_line = doc.cursor_line.min(doc.line_count().saturating_sub(1));
        }
        let _ = self.zed_collab.on_local_edit();
        let author = UiDeltaAuthor::Human("local-peer".to_owned());
        let _ = self.zed_delta.record_edit_op(
            author.clone(),
            &rel_path,
            line_1based,
            line_1based,
            0,
            "Reverted Git hunk",
            false,
        );
        self.sync_delta_record_op(
            &author,
            &rel_path,
            line_1based,
            line_1based,
            0,
            "Reverted Git hunk",
        );
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Reverted Git hunk at {rel_path}:{line_1based}.");
        Ok(())
    }

    /// Jumps to the next or previous LSP diagnostic across workspace files (read-only).
    pub fn jump_to_lsp_diagnostic(&mut self, forward: bool) -> Result<(), SurfaceError> {
        let mut sorted = self.shell.ide().lsp_overlay.diagnostics.clone();
        if sorted.is_empty() {
            self.status_message = "No LSP diagnostics available.".to_owned();
            return Ok(());
        }
        sorted.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then(a.line.cmp(&b.line))
                .then(a.character.cmp(&b.character))
        });
        let (cur_path, cur_line, cur_col) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| {
                (
                    d.rel_path.clone(),
                    d.cursor_line as u32,
                    d.cursor_col as u32,
                )
            })
            .unwrap_or_default();
        let target = if forward {
            sorted
                .iter()
                .find(|d| {
                    (d.path.as_str(), d.line, d.character) > (cur_path.as_str(), cur_line, cur_col)
                })
                .unwrap_or(&sorted[0])
        } else {
            sorted
                .iter()
                .rev()
                .find(|d| {
                    (d.path.as_str(), d.line, d.character) < (cur_path.as_str(), cur_line, cur_col)
                })
                .unwrap_or(&sorted[sorted.len() - 1])
        };
        let target_path = target.path.clone();
        let target_line = target.line;
        let target_col = target.character;
        let target_sev = match target.severity {
            1 => "error",
            2 => "warn",
            3 => "info",
            _ => "hint",
        };
        let target_msg = target.message.clone();
        if !target_path.is_empty()
            && self
                .workspace
                .active_doc
                .as_ref()
                .is_none_or(|d| d.rel_path != target_path)
        {
            self.open_workspace_file(&target_path)?;
        }
        self.select_editor_line(target_line as usize)?;
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.cursor_col = target_col as usize;
        }
        self.status_message = format!(
            "[{target_sev}] {target_path}:{} {target_msg}",
            target_line + 1
        );
        Ok(())
    }

    /// Prepares and applies (when connected to `srxd`) an LSP symbol rename.
    fn run_lsp_rename(
        &mut self,
        explicit_name: Option<&str>,
        kiosk: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some((rel_path, line, col, ident, full_text)) =
            self.workspace.active_doc.as_ref().map(|d| {
                let line_txt = d.buffer.line_utf8(d.cursor_line as u64).unwrap_or_default();
                let ident = active_ident_at_cursor(&line_txt, d.cursor_col);
                let full = d
                    .buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .unwrap_or_default();
                (d.rel_path.clone(), d.cursor_line, d.cursor_col, ident, full)
            })
        else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        if ident.is_empty() {
            return Err(SurfaceError::Platform(
                "no symbol at cursor to rename".to_owned(),
            ));
        }
        let new_name = match explicit_name {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    || !trimmed
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return Err(SurfaceError::Platform(format!(
                        "invalid rename identifier '{trimmed}'"
                    )));
                }
                if trimmed == ident {
                    return Err(SurfaceError::Platform(format!(
                        "new name '{trimmed}' matches current symbol"
                    )));
                }
                trimmed.to_owned()
            }
            None => {
                let candidate = self.editor_line_buf.trim();
                if !candidate.is_empty()
                    && candidate != ident
                    && candidate
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    candidate.to_owned()
                } else {
                    format!("{ident}_renamed")
                }
            }
        };
        if let Some(dir) = self.shell.daemon_state_dir()
            && let Some(root) = self.workspace.root.clone()
        {
            let (lang_id, _, _) = lsp_lang_and_command(&rel_path);
            let req = srx_proto::LspRenameReq {
                language_id: lang_id.to_owned(),
                uri: format!("file://{}/{rel_path}", root.display()),
                pos: srx_proto::LspPosDto {
                    line: u32::try_from(line).unwrap_or(u32::MAX),
                    character: u32::try_from(col).unwrap_or(u32::MAX),
                },
                new_name: new_name.clone(),
            };
            let ws_root_cb = root.clone();
            let old_ident = ident;
            let syncs = self.lsp_build_syncs(lang_id, false);
            let open = std::sync::Arc::clone(&self.lsp_open_docs);
            self.status_message = format!("Renaming '{old_ident}' -> '{new_name}'...");
            let dispatched = self.dispatch_bg_ipc(move || {
                let client = DesktopDaemonClient::new(dir);
                // Send the full current text of every open document first, in FIFO order.
                let snapshot = match lsp_run_syncs(&client, &open, syncs) {
                    Ok(snap) => snap,
                    Err(reason) => {
                        return Box::new(move |view: &mut SharbhDesktopView| {
                            view.status_message = format!("LSP rename skipped: {reason}");
                        });
                    }
                };
                let res = client.lsp_rename(&req);
                Box::new(move |view: &mut SharbhDesktopView| match res {
                    Ok(resp) => {
                        let mut preview = Vec::new();
                        for file in &resp.files {
                            let Some(rel) =
                                rel_path_from_workspace_file_uri(&ws_root_cb, &file.uri)
                            else {
                                continue;
                            };
                            for edit in &file.edits {
                                if preview.len() < crate::ide::MAX_LSP_OVERLAY_ITEMS {
                                    preview.push(crate::ide::LspRenamePreviewEntry {
                                        path: rel.clone(),
                                        line: edit.range.start.line,
                                        old_text: old_ident.clone(),
                                        new_text: edit.new_text.clone(),
                                    });
                                }
                            }
                        }
                        let count = preview.len();
                        view.shell.ide_mut().lsp_overlay.rename_preview = preview;
                        match view.apply_lsp_workspace_edits_guarded(resp.files, snapshot.as_ref())
                        {
                            Ok((applied, files_touched)) => {
                                view.status_message = format!(
                                    "Prepared {count} rename edit(s) (applied {applied} across {files_touched} file(s))."
                                );
                            }
                            Err(err) => {
                                view.status_message = format!("LSP rename blocked: {err}");
                            }
                        }
                    }
                    Err(err) => {
                        view.status_message = format!("LSP rename failed: {err}");
                    }
                })
            });
            if !dispatched {
                self.status_message =
                    "LSP rename not started: background queue is busy.".to_owned();
            }
        } else {
            let preview = collect_local_rename_preview(&rel_path, &full_text, &ident, &new_name);
            let count = preview.len();
            self.shell.ide_mut().lsp_overlay.rename_preview = preview;
            self.status_message =
                format!("Prepared {count} rename preview(s) for '{ident}' -> '{new_name}'.");
        }
        Ok(())
    }

    /// Applies an LSP code action's workspace edits confined to the workspace root.
    pub(crate) fn apply_lsp_code_action(&mut self, index: usize) -> Result<usize, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some((title, files)) = self
            .shell
            .ide()
            .lsp_overlay
            .code_actions
            .get(index)
            .map(|a| (a.title.clone(), a.edits.clone()))
        else {
            return Err(SurfaceError::Platform("code action not found".to_owned()));
        };
        // Refuse, and apply nothing, when the buffer or active file changed since the actions
        // loaded. Other errors (protected path, outside workspace root) still propagate.
        if let Some(snapshot) = self.lsp_code_actions_guard.clone()
            && !self.lsp_workspace_edits_match_guard(&snapshot, &files)
        {
            self.status_message = format!(
                "Code action '{title}' not applied: a document changed since the actions were loaded."
            );
            return Ok(0);
        }
        let (applied, file_count) = self.apply_lsp_workspace_edits(files)?;
        self.shell.ide_mut().lsp_overlay.code_actions.clear();
        self.lsp_code_actions_guard = None;
        if applied > 0 {
            self.status_message = format!(
                "Applied code action '{title}' ({applied} edit(s) across {file_count} file(s))."
            );
        } else {
            self.status_message = format!("Code action '{title}' had no applicable edits.");
        }
        Ok(applied)
    }

    /// Applies queued `lsp_overlay.rename_preview` entries atomically across workspace files.
    pub(crate) fn apply_lsp_rename_preview(&mut self) -> Result<(usize, usize), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let entries = self.shell.ide().lsp_overlay.rename_preview.clone();
        if entries.is_empty() {
            return Err(SurfaceError::Platform(
                "no rename preview entries to apply".to_owned(),
            ));
        }
        let ws_root = self.workspace.root.clone();
        let mut grouped: std::collections::BTreeMap<String, Vec<(u32, String, String)>> =
            std::collections::BTreeMap::new();
        for entry in entries {
            grouped.entry(entry.path).or_default().push((
                entry.line,
                entry.old_text,
                entry.new_text,
            ));
        }

        let mut files = Vec::with_capacity(grouped.len());
        for (path, line_edits) in grouped {
            let uri = match ws_root.as_ref() {
                Some(root) => format!("file://{}/{path}", root.display()),
                None => format!("file://{path}"),
            };
            let is_protected = crate::workspace::is_protected_write_path_for_human(&path);
            let doc_text = if is_protected {
                None
            } else if let Some(doc) = self
                .workspace
                .active_doc
                .as_ref()
                .filter(|d| d.rel_path == path)
                .or_else(|| self.workspace.open_docs.get(&path))
            {
                doc.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
                    .ok()
            } else if let Some(root) = ws_root.as_ref() {
                crate::workspace::EditorDocument::open_confined(root, &path)
                    .ok()
                    .and_then(|d| {
                        d.buffer
                            .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                            .ok()
                    })
            } else {
                None
            };

            let mut edits = Vec::new();
            if let Some(text) = doc_text {
                let lines: Vec<&str> = text.lines().collect();
                for (line_u32, old_text, new_text) in line_edits {
                    if old_text.is_empty() {
                        continue;
                    }
                    let Some(line_str) = lines.get(line_u32 as usize) else {
                        continue;
                    };
                    for (start_b, end_b) in whole_word_byte_spans(line_str, &old_text) {
                        let start_u16 = line_str[..start_b].encode_utf16().count();
                        let end_u16 = line_str[..end_b].encode_utf16().count();
                        edits.push(srx_proto::LspTextEditDto {
                            range: srx_proto::LspRangeDto {
                                start: srx_proto::LspPosDto {
                                    line: line_u32,
                                    character: u32::try_from(start_u16).unwrap_or(u32::MAX),
                                },
                                end: srx_proto::LspPosDto {
                                    line: line_u32,
                                    character: u32::try_from(end_u16).unwrap_or(u32::MAX),
                                },
                            },
                            new_text: new_text.clone(),
                        });
                    }
                }
            }
            files.push(srx_proto::LspFileEditsDto { uri, edits });
        }

        let (applied, file_count) = self.apply_lsp_workspace_edits(files)?;
        self.shell.ide_mut().lsp_overlay.rename_preview.clear();
        self.status_message =
            format!("Applied rename ({applied} edit(s) across {file_count} file(s)).");
        Ok((applied, file_count))
    }

    /// Follows a specific peer, syncs `CMD_COLLAB_FOLLOW` when live, and jumps to its cursor.
    pub(crate) fn follow_and_jump_to_peer(&mut self, peer_id: &str) -> Result<(), SurfaceError> {
        if !self.zed_collab.peers().contains_key(peer_id) {
            return Err(SurfaceError::Platform(format!(
                "collab peer '{peer_id}' not found"
            )));
        }
        self.zed_collab.follow_peer(peer_id)?;
        let peer_id_owned = peer_id.to_owned();
        if let Some(dir) = self.shell.daemon_state_dir()
            && let Some(node_id) = crate::zed_collab::parse_peer_node_id(peer_id)
        {
            let _ = self.dispatch_bg_ipc(move || {
                let _ = DesktopDaemonClient::new(dir).collab_follow(&srx_proto::CollabFollowReq {
                    target_node_id: Some(node_id),
                });
                Box::new(|_| {})
            });
        }
        if let Some((doc, line, _col)) = self
            .zed_collab
            .synced_cursor()
            .map(|(d, l, c)| (d.to_owned(), l, c))
        {
            if !doc.is_empty() {
                self.jump_to_followed_peer(&doc, line);
            }
            self.status_message = format!("Following P2P peer {peer_id_owned} ({doc}:{line}).");
        } else {
            self.status_message = format!("Following P2P peer {peer_id_owned}.");
        }
        Ok(())
    }

    /// Syncs the active document to the live language server. The send path chooses `didOpen` the
    /// first time a document is seen and a full `didChange` after that; the full text goes every
    /// time, because these follow explicit user edits. This is the one sync path; typing, open,
    /// completion, replace, and the format, rename and code action commands all build on it.
    pub(crate) fn lsp_sync_active_doc(&mut self) {
        let Some(dir) = self.shell.daemon_state_dir() else {
            return;
        };
        let Some(rel_path) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return;
        };
        let (lang_id, _, _) = lsp_lang_and_command(&rel_path);
        let Some((syncs, _snapshot)) = self.lsp_build_syncs(lang_id, true) else {
            return;
        };
        let open = std::sync::Arc::clone(&self.lsp_open_docs);
        let _ = self.dispatch_bg_ipc(move || {
            let client = DesktopDaemonClient::new(dir);
            let _ = lsp_send_syncs(&client, &open, &syncs);
            Box::new(|_view: &mut SharbhDesktopView| {})
        });
    }

    /// Builds a full-text sync for the active document and, unless `active_only`, every other open
    /// document of `language_id`, active first. Each sync takes the next monotonic version now, so
    /// versions only increase even when two edits are built before a reply. The didOpen-or-didChange
    /// choice is made at send time. Returns the ordered syncs and a text-hash snapshot, or `None`.
    fn lsp_build_syncs(&mut self, language_id: &str, active_only: bool) -> Option<LspSyncBatch> {
        if self.shell.is_kiosk_tv() || !self.active_lsp_languages.contains(language_id) {
            return None;
        }
        let root = self.workspace.root.clone()?;
        // The active buffer first, then the other open tabs in path order. The active document
        // also lives in `open_docs`; the active entry wins so its live buffer is synced.
        let mut ordered: Vec<(String, String)> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        if let Some(d) = self.workspace.active_doc.as_ref() {
            let (lang, _, _) = lsp_lang_and_command(&d.rel_path);
            if lang == language_id {
                seen.insert(d.rel_path.clone());
                ordered.push((d.rel_path.clone(), lsp_doc_full_text(d)));
            }
        }
        if !active_only {
            for (rel, doc) in &self.workspace.open_docs {
                if seen.contains(rel) {
                    continue;
                }
                let (lang, _, _) = lsp_lang_and_command(rel);
                if lang == language_id {
                    ordered.push((rel.clone(), lsp_doc_full_text(doc)));
                }
            }
        }
        if ordered.is_empty() {
            return None;
        }
        let mut snapshot = std::collections::BTreeMap::new();
        let mut syncs = Vec::new();
        for (rel, text) in ordered {
            snapshot.insert(rel.clone(), lsp_text_hash(&text));
            let version = self.lsp_next_version();
            let uri = format!("file://{}/{rel}", root.display());
            syncs.push(LspSync {
                language: language_id.to_owned(),
                rel,
                uri,
                version,
                text,
            });
        }
        Some((syncs, snapshot))
    }

    /// Returns the next monotonic LSP document version. Only increases; gaps are allowed.
    fn lsp_next_version(&mut self) -> i32 {
        self.lsp_version = self.lsp_version.saturating_add(1);
        self.lsp_version
    }

    /// Returns `true` when the active document still matches `snapshot`: same file, same text hash.
    fn lsp_active_doc_matches(
        &self,
        snapshot: &std::collections::BTreeMap<String, [u8; 32]>,
    ) -> bool {
        self.workspace.active_doc.as_ref().is_some_and(|d| {
            snapshot.get(&d.rel_path).copied() == Some(lsp_text_hash(&lsp_doc_full_text(d)))
        })
    }

    /// Returns `true` when file `rel` still matches `snapshot` by text hash. A file open now must
    /// hash to the snapshot value; a file that is not open is read from disk by the server, so it
    /// needs no check and must be absent from both.
    fn lsp_doc_hash_matches(
        &self,
        snapshot: &std::collections::BTreeMap<String, [u8; 32]>,
        rel: &str,
    ) -> bool {
        let current = self
            .workspace
            .active_doc
            .as_ref()
            .filter(|d| d.rel_path == rel)
            .or_else(|| self.workspace.open_docs.get(rel))
            .map(|d| lsp_text_hash(&lsp_doc_full_text(d)));
        snapshot.get(rel).copied() == current
    }

    /// Returns `true` when every file a workspace-edit reply touches still matches the text hash
    /// captured when the request was sent.
    fn lsp_workspace_edits_match_guard(
        &self,
        snapshot: &std::collections::BTreeMap<String, [u8; 32]>,
        files: &[srx_proto::LspFileEditsDto],
    ) -> bool {
        let ws_root = self.workspace.root.as_ref();
        for file in files {
            let Some(rel) = ws_root
                .and_then(|root| rel_path_from_workspace_file_uri(root, &file.uri))
                .or_else(|| {
                    self.workspace
                        .active_doc
                        .as_ref()
                        .map(|d| d.rel_path.clone())
                        .filter(|rel| file.uri == format!("file://{rel}"))
                })
            else {
                // A URI we cannot resolve to a workspace file is rejected later in validation.
                continue;
            };
            if !self.lsp_doc_hash_matches(snapshot, &rel) {
                return false;
            }
        }
        true
    }
}

/// Full UTF-8 text of an editor document buffer.
fn lsp_doc_full_text(doc: &crate::workspace::EditorDocument) -> String {
    doc.buffer
        .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
        .unwrap_or_default()
}

/// BLAKE3 hash of document text; the identity a reply guard is checked against.
fn lsp_text_hash(text: &str) -> [u8; 32] {
    *blake3::hash(text.as_bytes()).as_bytes()
}

/// Set of documents a server has open, keyed by language id and workspace path.
type LspOpenDocs = std::sync::Mutex<std::collections::BTreeSet<(String, String)>>;

/// Sends the syncs built for a command first, then returns the snapshot to guard the reply, or the
/// reason the sync failed. One "send, or give the reason" path for format, rename and code actions.
/// The snapshot is `None` when LSP is off for the language.
fn lsp_run_syncs(
    client: &DesktopDaemonClient,
    open: &LspOpenDocs,
    syncs: Option<LspSyncBatch>,
) -> Result<Option<std::collections::BTreeMap<String, [u8; 32]>>, String> {
    match syncs {
        Some((msgs, snapshot)) => {
            lsp_send_syncs(client, open, &msgs)?;
            Ok(Some(snapshot))
        }
        None => Ok(None),
    }
}

/// Sends each sync in FIFO order, choosing `didOpen` when `open` does not list the document and a
/// full `didChange` otherwise, and inserting into `open` only after a successful `didOpen` so a
/// failed send is retried as a `didOpen`. Returns the reason at the first failure. Worker only.
fn lsp_send_syncs(
    client: &DesktopDaemonClient,
    open: &LspOpenDocs,
    syncs: &[LspSync],
) -> Result<(), String> {
    for sync in syncs {
        let key = (sync.language.clone(), sync.rel.clone());
        let already_open = open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&key);
        let sent = if already_open {
            client.lsp_did_change(&srx_proto::LspDidChangeReq {
                language_id: sync.language.clone(),
                uri: sync.uri.clone(),
                version: sync.version,
                text: sync.text.clone(),
            })
        } else {
            client.lsp_did_open(&srx_proto::LspDidOpenReq {
                language_id: sync.language.clone(),
                uri: sync.uri.clone(),
                version: sync.version,
                text: sync.text.clone(),
            })
        };
        if let Err(err) = sent {
            return Err(format!("could not sync document text to the server: {err}"));
        }
        if !already_open {
            open.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key);
        }
    }
    Ok(())
}

/// Drops every document of `language` from `open`, so a restarted server receives a fresh
/// `didOpen` for each. srx-index always spawns a new process on start, so a start always clears.
fn lsp_clear_language(open: &LspOpenDocs, language: &str) {
    open.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|(lang, _)| lang != language);
}

/// A batch of document syncs with the text-hash snapshot captured for the all-or-nothing guard.
type LspSyncBatch = (Vec<LspSync>, std::collections::BTreeMap<String, [u8; 32]>);

/// One document sync sent before a request: the full text with a monotonic version. The didOpen
/// or didChange choice is made at send time from the shared open set.
pub(crate) struct LspSync {
    language: String,
    rel: String,
    uri: String,
    version: i32,
    text: String,
}

fn lsp_pos_to_byte_offset(
    buffer: &srx_editor::RopeBuffer,
    pos: srx_proto::LspPosDto,
) -> srx_editor::ByteOffset {
    let Some(range) = buffer.line_byte_range(pos.line as u64) else {
        return buffer.len_bytes();
    };
    let line = buffer.slice_utf8(range.clone()).unwrap_or_default();
    let stripped = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(&line);
    let target_u16 = pos.character as usize;
    let mut seen_u16 = 0usize;
    let mut byte_rel = stripped.len();
    for (idx, ch) in stripped.char_indices() {
        if seen_u16 >= target_u16 {
            byte_rel = idx;
            break;
        }
        seen_u16 = seen_u16.saturating_add(ch.len_utf16());
    }
    srx_editor::ByteOffset(
        range
            .start
            .0
            .saturating_add(byte_rel as u64)
            .min(buffer.len_bytes().0),
    )
}

/// Applies non-overlapping UTF-16 LSP text edits atomically in reverse byte order.
pub(crate) fn apply_lsp_text_edits(
    doc: &mut crate::workspace::EditorDocument,
    edits: &[srx_proto::LspTextEditDto],
) -> usize {
    if edits.is_empty() {
        return 0;
    }
    let mut mapped: Vec<(srx_editor::ByteOffset, srx_editor::ByteOffset, String)> = edits
        .iter()
        .map(|e| {
            let s = lsp_pos_to_byte_offset(&doc.buffer, e.range.start);
            let en = lsp_pos_to_byte_offset(&doc.buffer, e.range.end);
            if s.0 <= en.0 {
                (s, en, e.new_text.clone())
            } else {
                (en, s, e.new_text.clone())
            }
        })
        .collect();
    mapped.sort_by(|a, b| b.0.0.cmp(&a.0.0).then_with(|| b.1.0.cmp(&a.1.0)));

    let mut batch = Vec::with_capacity(mapped.len());
    let mut min_start = u64::MAX;
    for (start, end, replacement) in mapped {
        if end.0 > min_start {
            continue;
        }
        min_start = start.0;
        batch.push(srx_editor::TextEdit {
            range: start..end,
            replacement,
        });
    }
    if batch.is_empty() {
        return 0;
    }
    doc.record_change("editor.language_server_edit", |doc| {
        if doc.buffer.apply_batch(doc.buffer.rev(), &batch).is_ok() {
            doc.sync_cursor_state_from_line_col();
            batch.len()
        } else {
            0
        }
    })
}

/// Converts a `file://` URI into a workspace-relative path, rejecting traversal and BiDi controls.
pub(crate) fn rel_path_from_workspace_file_uri(
    root: &std::path::Path,
    uri: &str,
) -> Option<String> {
    let raw_path = uri.strip_prefix("file://")?;
    if raw_path.trim().is_empty() || raw_path.chars().any(srx_proto::is_invisible_or_control) {
        return None;
    }
    let target = std::path::Path::new(raw_path);
    if target
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let rel = target.strip_prefix(root).ok().or_else(|| {
        let canon = root.canonicalize().ok()?;
        let _ = canon;
        None
    });
    let rel_owned = match rel {
        Some(p) => p.to_path_buf(),
        None => {
            let canon_root = root.canonicalize().ok()?;
            target.strip_prefix(&canon_root).ok()?.to_path_buf()
        }
    };
    if rel_owned.as_os_str().is_empty() {
        return None;
    }
    let out = rel_owned.to_string_lossy().replace('\\', "/");
    if out.is_empty() || out.starts_with('/') {
        None
    } else {
        Some(out)
    }
}

fn propose_inline_assistant_transform(selected: &str, prompt: &str, generation: u32) -> String {
    let clean_prompt = crate::zed_runtime::sanitize_runtime_output(prompt, 256);
    let lower = clean_prompt.to_ascii_lowercase();
    let trim_lines = |text: &str| {
        let trailing_nl = text.ends_with('\n');
        let mut out = text
            .lines()
            .map(|l| l.trim_end_matches([' ', '\t']))
            .collect::<Vec<_>>()
            .join("\n");
        if trailing_nl {
            out.push('\n');
        }
        out
    };
    if lower.contains("trim") || lower.contains("clean") {
        return trim_lines(selected);
    }
    if lower.contains("upper") {
        return selected.to_ascii_uppercase();
    }
    if lower.contains("doc") || lower.contains("comment") {
        return if generation > 1 {
            format!("/// {clean_prompt} (v{generation})\n{selected}")
        } else {
            format!("/// {clean_prompt}\n{selected}")
        };
    }
    let trimmed = trim_lines(selected);
    if generation > 1 {
        format!("// {clean_prompt} (rev {generation})\n{trimmed}")
    } else if trimmed == selected {
        format!("// {clean_prompt}\n{trimmed}")
    } else {
        trimmed
    }
}

fn whole_word_byte_spans(line: &str, ident: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if ident.is_empty() {
        return out;
    }
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut search_from = 0usize;
    while let Some(rel) = line[search_from..].find(ident) {
        let start = search_from + rel;
        let end = start + ident.len();
        let before_ok = line[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !is_word(c));
        let after_ok = line[end..].chars().next().is_none_or(|c| !is_word(c));
        if before_ok && after_ok {
            out.push((start, end));
            search_from = end;
        } else {
            search_from = start.saturating_add(1).min(line.len());
            while search_from < line.len() && !line.is_char_boundary(search_from) {
                search_from = search_from.saturating_add(1);
            }
        }
    }
    out
}

fn contains_whole_word(line: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut start = 0usize;
    while let Some(rel) = line[start..].find(ident) {
        let abs = start + rel;
        let end = abs + ident.len();
        let before_ok = line[..abs].chars().next_back().is_none_or(|c| !is_ident(c));
        let after_ok = line[end..].chars().next().is_none_or(|c| !is_ident(c));
        if before_ok && after_ok {
            return true;
        }
        start = end;
    }
    false
}

fn collect_local_references(
    rel_path: &str,
    text: &str,
    ident: &str,
) -> Vec<crate::ide::LspOverlaySymbol> {
    if ident.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if contains_whole_word(line, ident) {
            out.push(crate::ide::LspOverlaySymbol {
                name: ident.to_owned(),
                kind: "reference".to_owned(),
                path: rel_path.to_owned(),
                line: u32::try_from(idx).unwrap_or(u32::MAX),
            });
            if out.len() >= 256 {
                break;
            }
        }
    }
    out
}

fn collect_local_rename_preview(
    rel_path: &str,
    text: &str,
    ident: &str,
    new_name: &str,
) -> Vec<crate::ide::LspRenamePreviewEntry> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if contains_whole_word(line, ident) {
            out.push(crate::ide::LspRenamePreviewEntry {
                path: rel_path.to_owned(),
                line: u32::try_from(idx).unwrap_or(u32::MAX),
                old_text: ident.to_owned(),
                new_text: new_name.to_owned(),
            });
            if out.len() >= 256 {
                break;
            }
        }
    }
    out
}

fn infer_local_signature_help(text: &str, line: usize, col: usize) -> Option<String> {
    let cur_line = text.lines().nth(line)?;
    let prefix: String = cur_line.chars().take(col).collect();
    let open = prefix.rfind('(')?;
    let before = prefix[..open].trim_end();
    let callee: String = before
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if callee.is_empty() {
        return None;
    }
    for l in text.lines() {
        let trimmed = l.trim_start();
        for kw in ["pub async fn ", "async fn ", "pub fn ", "fn ", "def "] {
            if let Some(rest) = trimmed.strip_prefix(kw)
                && rest.starts_with(&format!("{callee}("))
            {
                return Some(trimmed.trim_end_matches('{').trim().to_owned());
            }
        }
    }
    Some(format!("{callee}(...)"))
}

fn collect_local_inlay_hints(text: &str) -> Vec<crate::ide::LspOverlayInlayHint> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("let ")
            && let Some((lhs, rhs)) = rest.split_once('=')
            && !lhs.contains(':')
        {
            let rhs = rhs.trim().trim_end_matches(';');
            let hint = if rhs.starts_with('"') {
                ": &str"
            } else if rhs == "true" || rhs == "false" {
                ": bool"
            } else if rhs.parse::<i64>().is_ok() {
                ": i64"
            } else {
                continue;
            };
            let eq_pos = line.find('=').unwrap_or(0);
            let col = line[..eq_pos].trim_end().chars().count();
            out.push(crate::ide::LspOverlayInlayHint {
                line: u32::try_from(idx).unwrap_or(u32::MAX),
                character: u32::try_from(col).unwrap_or(u32::MAX),
                label: hint.to_owned(),
            });
            if out.len() >= 128 {
                break;
            }
        }
    }
    out
}
