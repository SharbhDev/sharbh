//! Static `0 B JS` marketing and migration pages for native editor and outliner parity.

use crate::cli::SiteTarget;
use crate::markdown::html_escape;
use crate::routes::UrlResolver;
use crate::theme::icon;

/// Renders `/editor/` on `--target website` (`sharbh.dev`).
pub fn render_editor_page(resolver: &UrlResolver, is_pre_ga: bool) -> String {
    let migrate_href = html_escape(&resolver.href("/migrate/sublime/"));
    let drill_href = html_escape(&resolver.href("/learn/play/editor/"));
    let downloads_href = html_escape(&resolver.href("/downloads/"));
    let bench_href = html_escape(&resolver.href("/benchmarks/"));
    let spec_href = html_escape(&resolver.href("/docs/features/editor/"));
    let ide_href = html_escape(&resolver.href("/ide/"));
    let ext_icon = icon("external-link");
    let arrow = icon("arrow-right");
    let web_lead_note = if is_pre_ga {
        "<code>app.sharbh.dev/editor</code> (<code>v0.3.0</code> staged &mdash; Access-Gated)"
            .to_owned()
    } else {
        format!(
            "<a href=\"https://app.sharbh.dev/editor\" rel=\"noopener noreferrer\" target=\"_blank\"><code>app.sharbh.dev/editor</code> {ext_icon}</a>, <code>v0.3.0</code> staged &mdash; Access-Gated"
        )
    };
    let primary_cta = if is_pre_ga {
        format!(
            "<a class=\"btn btn-primary\" href=\"{migrate_href}\">Migrate from Sublime Text {arrow}</a>"
        )
    } else {
        format!(
            "<a class=\"btn btn-primary\" href=\"https://app.sharbh.dev/editor\" rel=\"noopener noreferrer\" target=\"_blank\">Web Editor (v0.3.0 Access-Gated) {ext_icon}</a> \
<a class=\"btn\" href=\"{migrate_href}\">Migrate from Sublime Text {arrow}</a>"
        )
    };

    format!(
        "<h1>Native Editor Parity Across Six Surfaces</h1>\n\
<p class=\"lead\">Fast, fail-closed editing built in pure Rust without embedded Python, Oniguruma, or unsafe memory maps. Run the native binary locally with <code>srx edit</code>, or preview the hosted web workbench ({web_lead_note}).</p>\n\
<div class=\"grid grid-2\">\n\
<article class=\"card\"><h3>Core Speed &amp; Workflows</h3><p class=\"muted\">Multi-cursor editing, column selection, compound <code>Goto Anything</code> (<code>file@symbol:line#term</code>), bounded regex find and replace, bookmarks, macros, and atomic undo groups share one headless <code>EditorSession</code>.</p></article>\n\
<article class=\"card\"><h3>Large-File Safety</h3><p class=\"muted\">Files above the editable threshold open in read-only <code>LargeFileMode</code> with an <code>8 MiB</code> LRU pager on desktop (<code>2 MiB</code> on SSH TUI). External truncation raises a conflict banner.</p></article>\n\
<article class=\"card\"><h3>Secret-Free Hot-Exit</h3><p class=\"muted\">Atomic recovery restores dirty buffers after crashes. Every file-backed buffer passes <code>LinearSecretMatcher</code> first so tokens never write to disk.</p></article>\n\
<article class=\"card\"><h3>Zero-Slot CLI Wait</h3><p class=\"muted\">Use <code>srx edit -w</code> as <code>EDITOR</code> or <code>GIT_EDITOR</code>. A passed OS wait pipe wakes the CLI on close or GUI crash without holding <code>srxd</code> RPC slots.</p></article>\n\
</div>\n\
<h2>Six Native Surfaces</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Surface</th><th>Runtime</th><th>Editor Capabilities</th><th>Hard Boundary</th></tr></thead><tbody>\
<tr><td>Desktop GUI</td><td><code>srx-ui</code> (GPUI)</td><td>Multi-pane splits, command palette, hot-exit, <code>system-native</code> first paint</td><td>Zero Python; zero unsafe <code>mmap</code></td></tr>\
<tr><td>SSH TUI</td><td><code>srx-tui</code></td><td><code>&gt;= 100</code>-col split, Kitty keyboard protocol, <code>50 ms</code> Escape timeout, Tab isolation</td><td>Zero <code>tree-sitter</code> C linkage; <code>&lt; 30 MiB</code> RSS</td></tr>\
<tr><td>Web</td><td><code>srx-web</code> (<code>wasm32</code>)</td><td>Isolated WASM editor island, strict Document vs Worker CSP, compact hot-exit</td><td>Zero browser storage (no cookies or Web Storage)</td></tr>\
<tr><td>Mobile</td><td><code>srx-mobile</code></td><td>Thin <code>EditorFrameRequest</code> protocol, bounded viewport diffs, macro playback</td><td>Frozen 8-symbol C-ABI; zero <code>srx-editor</code> linkage</td></tr>\
<tr><td>CLI</td><td><code>srx</code></td><td><code>srx edit</code>, <code>srx edit -w</code>, <code>srx import sublime</code></td><td>Closed Git worktree allowlist; passed OS wait pipe</td></tr>\
<tr><td>TV Kiosk</td><td><code>srx-kit::tv</code></td><td>Read-only wallboard status with 5% overscan safe area</td><td>No mutable editor input or unsafe confirms</td></tr>\
</tbody></table></div>\n\
<h2>Launch &amp; Explore</h2>\n\
<p>{primary_cta} \
<a class=\"btn\" href=\"{drill_href}\">Editor Drill (0 B JS) {arrow}</a> \
<a class=\"btn\" href=\"{ide_href}\">Native IDE Parity {arrow}</a> \
<a class=\"btn\" href=\"{bench_href}\">Benchmarks {arrow}</a> \
<a class=\"btn\" href=\"{downloads_href}\">Downloads {arrow}</a> \
<a class=\"btn\" href=\"{spec_href}\">Editor Spec {arrow}</a></p>\n"
    )
}

/// Renders `/migrate/sublime/` on `--target website` (`sharbh.dev`).
pub fn render_migrate_sublime_page(resolver: &UrlResolver) -> String {
    let editor_href = html_escape(&resolver.href("/editor/"));
    let drill_href = html_escape(&resolver.href("/learn/play/editor/"));
    let downloads_href = html_escape(&resolver.href("/downloads/"));
    let bench_href = html_escape(&resolver.href("/benchmarks/"));
    let arrow = icon("arrow-right");

    format!(
        "<h1>Migrate from Sublime Text</h1>\n\
<p class=\"lead\">Import familiar keymaps, projects, declarative macros, snippets, and color schemes passively into <code>sublime.toml</code> without executing untrusted scripts or weakening fail-closed defaults.</p>\n\
<h2>1. Import Existing Configuration</h2>\n\
<div class=\"code-frame cli-card\"><div class=\"code-head\"><span class=\"code-lang\">shell</span><span class=\"cli-hint\">Click command to select</span></div>\
<pre><code><span class=\"cli-line\"><span class=\"cli-cmd\">srx import sublime --keymap Default.sublime-keymap --project app.sublime-project --macro trim.sublime-macro --snippet rust.sublime-snippet --color-scheme theme.sublime-color-scheme</span></span></code></pre></div>\n\
<p class=\"prose\">Sharbh writes the imported layer to <code>&lt;config_dir&gt;/sublime.toml</code> below <code>UserGlobal</code> precedence. Review skipped commands, rejected paths, and blocked chords in the structured import report.</p>\n\
<h2>2. Use Sharbh as Your CLI and Git Editor</h2>\n\
<div class=\"code-frame cli-card\"><div class=\"code-head\"><span class=\"code-lang\">shell</span><span class=\"cli-hint\">Click command to select</span></div>\
<pre><code><span class=\"cli-line\"><span class=\"cli-cmd\">EDITOR=&quot;srx edit -w&quot; git commit</span></span></code></pre></div>\n\
<p class=\"prose\">The wait pipe wakes <code>git</code> as soon as the buffer closes or the GUI exits. Linked worktrees verify canonical <code>gitdir:</code> back-pointers and allow only transient Git edit targets.</p>\n\
<h2>3. Passive Safety Boundaries</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Sublime Text Artifact</th><th>Sharbh Behavior</th><th>Reason</th></tr></thead><tbody>\
<tr><td><code>.sublime-keymap</code></td><td>Imported passively</td><td>Unknown commands are listed and skipped; <code>SafetyCapsuleLock</code> chords stay protected</td></tr>\
<tr><td><code>.sublime-project</code></td><td>Imported passively</td><td>Rejects symlinks, external roots, deep JSON, and sensitive paths</td></tr>\
<tr><td><code>.sublime-macro</code></td><td>Converted to bounded declarative ops</td><td>Enforces <code>MAX_MACRO_STEPS</code>; zero arbitrary code execution</td></tr>\
<tr><td><code>.sublime-snippet</code></td><td>Imported passively</td><td>Enforces <code>64 KiB</code> cap with <code>CDATA</code> and basic XML entities; rejects DTD and XXE</td></tr>\
<tr><td><code>.sublime-color-scheme</code></td><td>Imported passively</td><td>Resolves single-pass variables with strict hex colors and WCAG AA checks</td></tr>\
<tr><td><code>.sublime-build</code></td><td>Rejected</td><td>Untrusted shell build tasks never run during import</td></tr>\
<tr><td>Python 3.8 plugins</td><td>Excluded</td><td>Replaced by capability-sandboxed <code>WASI 0.3</code> plugins</td></tr>\
</tbody></table></div>\n\
<h2>Next Steps</h2>\n\
<p><a class=\"btn btn-primary\" href=\"{editor_href}\">Editor Overview {arrow}</a> \
<a class=\"btn\" href=\"{drill_href}\">Editor Drill (0 B JS) {arrow}</a> \
<a class=\"btn\" href=\"{bench_href}\">Benchmarks {arrow}</a> \
<a class=\"btn\" href=\"{downloads_href}\">Downloads {arrow}</a></p>\n"
    )
}

/// Renders `/outliner/` on `--target website` and `/features/outliner/` on `--target gh-pages`.
pub fn render_outliner_page(resolver: &UrlResolver, is_pre_ga: bool, target: SiteTarget) -> String {
    let ext_icon = icon("external-link");
    let arrow = icon("arrow-right");
    let web_lead_note = if is_pre_ga {
        "<code>app.sharbh.dev/outliner</code> (<code>v0.1.0</code> planned &mdash; Pre-GA)"
            .to_owned()
    } else {
        format!(
            "<a href=\"https://app.sharbh.dev/outliner\" rel=\"noopener noreferrer\" target=\"_blank\"><code>app.sharbh.dev/outliner</code> {ext_icon}</a>, <code>v0.1.0</code> local-first"
        )
    };
    let actions_html = match target {
        SiteTarget::Website => {
            let migrate_href = html_escape(&resolver.href("/migrate/logseq/"));
            let drill_href = html_escape(&resolver.href("/learn/play/outliner/"));
            let editor_href = html_escape(&resolver.href("/editor/"));
            let bench_href = html_escape(&resolver.href("/benchmarks/"));
            let downloads_href = html_escape(&resolver.href("/downloads/"));
            let primary_cta = if is_pre_ga {
                format!(
                    "<a class=\"btn btn-primary\" href=\"{migrate_href}\">Migrate from Logseq {arrow}</a>"
                )
            } else {
                format!(
                    "<a class=\"btn btn-primary\" href=\"https://app.sharbh.dev/outliner\" rel=\"noopener noreferrer\" target=\"_blank\">Web Outliner {ext_icon}</a> \
<a class=\"btn\" href=\"{migrate_href}\">Migrate from Logseq {arrow}</a>"
                )
            };
            format!(
                "{primary_cta} \
<a class=\"btn\" href=\"{drill_href}\">Outliner Drill (0 B JS) {arrow}</a> \
<a class=\"btn\" href=\"{editor_href}\">Native Editor {arrow}</a> \
<a class=\"btn\" href=\"{bench_href}\">Benchmarks {arrow}</a> \
<a class=\"btn\" href=\"{downloads_href}\">Downloads {arrow}</a>"
            )
        }
        SiteTarget::GhPages => {
            let drill_href = html_escape(&resolver.href("/games/outliner/"));
            let editor_href = html_escape(&resolver.href("/features/editor/"));
            let docs_href = html_escape(&resolver.href("/docs/"));
            let ide_href = html_escape(&resolver.href("/ide/"));
            format!(
                "<a class=\"btn btn-primary\" href=\"{drill_href}\">Outliner Drill (0 B JS) {arrow}</a> \
<a class=\"btn\" href=\"{editor_href}\">Editor Spec {arrow}</a> \
<a class=\"btn\" href=\"{ide_href}\">Native IDE Parity {arrow}</a> \
<a class=\"btn\" href=\"{docs_href}\">Docs Hub {arrow}</a>"
            )
        }
    };

    format!(
        "<h1>Native Outliner Parity Across Six Surfaces</h1>\n\
<p class=\"lead\">Clean-room pure-Rust knowledge graph and dual-grammar Markdown outliner with zero Electron, zero ClojureScript, and zero AGPL code. Use <code>srx journal</code> and <code>srx notes</code> locally, or inspect the web specification ({web_lead_note}).</p>\n\
<div class=\"grid grid-2\">\n\
<article class=\"card\"><h3>Explicit Vault Markers</h3><p class=\"muted\">Only directories with <code>.srx/vault.toml</code> or <code>logseq/config.edn</code> activate vault indexing. A bare <code>pages/</code> directory never triggers outliner mode or changes <code>ThreadFirst</code> cold-start.</p></article>\n\
<article class=\"card\"><h3>Lossless Dual Grammar</h3><p class=\"muted\"><code>BulletOutliner</code> parses journals and block lists while <code>ProseSections</code> keeps ordinary Markdown and <code>srx:sync</code> markers byte-identical on round-trip.</p></article>\n\
<article class=\"card\"><h3>Dormant SQLite Graph Worker</h3><p class=\"muted\"><code>srx-index</code> stays unspawned at daemon start, uses <code>STRICT</code> tables partitioned by <code>vault_id</code>, and enforces fail-closed read-only SQLite authorizers for flat <code>{{{{query ...}}}}</code> blocks.</p></article>\n\
<article class=\"card\"><h3>CAS &amp; Secret-Safe Saves</h3><p class=\"muted\"><code>OutlinerPatchFile</code> checks path confinement, <code>expected_blake3</code> compare-and-swap, atomic rename, and <code>LinearSecretMatcher</code> auto-save pause before disk writes. <code>OutlinerRenamePage</code> (<code>0x0820</code>) renames pages atomically and rewrites matching vault backlinks outside code spans.</p></article>\n\
</div>\n\
<h2>Six Native Surfaces</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Surface</th><th>Runtime</th><th>Outliner Capabilities</th><th>Hard Boundary</th></tr></thead><tbody>\
<tr><td>Desktop GUI</td><td><code>srx-ui</code> (GPUI)</td><td><code>DocsOutline</code> peer stage, <code>Journals</code> multi-day stream, <code>AllPages</code> search &amp; create, live <code>/</code>/<code>[[</code>/<code>((</code>/<code>#</code> completions, inline formatting shortcuts, fold/zoom shortcuts, <code>.srx/logseq.toml</code> settings editor, saved <code>Home</code> &amp; <code>Favorites</code> (&#9733;), page &amp; block property editors, inline &amp; display LaTeX math (<code>$...$</code>, <code>$$...$$</code>), declarative macros, <code>{{{{video}}}}</code> &amp; <code>{{{{renderer}}}}</code> spans, inline vault raster assets (PNG/JPEG/WebP), child/sibling block insert &amp; zoom breadcrumbs, clean Markdown/text export, live local &amp; daemon transclusion, sortable query table views, alias navigation &amp; unlinked alias discovery, namespace breadcrumbs &amp; hierarchy tree, direct task checkboxes, <code>SCHEDULED</code>/<code>DEADLINE</code> editor, <code>due</code> badges, repeating tasks, callout admonitions, persistent <code>collapsed:: true</code> fold, <code>:LOGBOOK:</code> clock, <code>((id))</code> block ref, atomic page rename (<code>0x0820</code>), atomic page delete (<code>0x0821</code>), one-click mention <code>Link</code>, template chips, <code>BlockStack</code> drawer, 1&ndash;2 hop neighbors, cloze-masked <code>SRS</code> flip, <code>Graph</code>, <code>Datalog</code>, <code>Whiteboard</code>/<code>PDF</code>, <code>.org</code> OrgOutliner edit, subtree delete, static embed cards</td><td>Zero <code>rusqlite</code> or WebKit linkage</td></tr>\
<tr><td>SSH TUI</td><td><code>srx-tui</code></td><td><code>Journals</code> stream (<code>m</code>), <code>AllPages</code> picker (<code>l</code>), fold-all/expand-all (<code>C</code>/<code>E</code>), live <code>/</code>/<code>[[</code>/<code>((</code>/<code>#</code> completions, <code>/journal</code>, <code>/home</code>, <code>/pages</code>, <code>/new-page</code>, <code>/rename-page</code>, <code>/delete-page</code>, <code>/block-ref</code>, <code>/clock</code>, <code>/schedule</code>, <code>/deadline</code>, <code>/prop</code>, <code>/page-prop</code>, <code>/backlinks</code>, <code>/link-mention</code>, <code>/favorites</code>, <code>/outliner-settings</code>, <code>/macro</code>, <code>/assets</code>, <code>/zoom</code>, <code>/add-block</code>, <code>/export-note</code>, <code>/transclude</code>, <code>/query-table</code>, <code>/aliases</code>, <code>/ns</code>, <code>/template</code>, <code>/delete-block</code>, <code>/outliner</code>, <code>/srs</code>, <code>/graph</code>, <code>/datalog</code>, <code>/whiteboard</code>, <code>/pdf-notes</code>, callout admonitions, math spans, persistent fold, split neighbors at <code>&gt;= 100</code> cols, <code>80x24</code> modal</td><td><code>ApprovalModal</code> keeps priority; <code>TuiPane::ALL</code> stays 6 panes</td></tr>\
<tr><td>Web</td><td><code>srx-web</code> (<code>wasm32</code>)</td><td><code>0 B JS</code> SSR 3-column split <code>?ref=</code> right sidebar &amp; inline <code>&#x229E;</code> pins on <code>/notes</code>, <code>/notes/:slug</code>, <code>/journal</code>, and <code>/journals</code> stream, rich blocks, inline &amp; display math (<code>$...$</code>, <code>$$...$$</code>), declarative macros, <code>{{{{video}}}}</code> &amp; <code>{{{{renderer}}}}</code>, sandboxed <code>/outliner/asset/*</code> raster images, <code>?zoom=</code> block breadcrumbs, <code>/outliner/block/insert</code>, <code>/outliner/export</code> clean Markdown/text export, live secret-safe transclusion (<code>((uuid))</code>, <code>{{{{embed ...}}}}</code>), <code>/agenda?view=table</code> sortable query tables, alias resolution on <code>/notes/:alias</code> &amp; unlinked alias mentions, namespace breadcrumbs &amp; hierarchy tree, labeled external links, callout admonitions, collapsible outlines, Operator inline edit, page &amp; block property editors, planning editor, <code>/outliner/settings</code>, <code>/outliner/macros</code>, mention link, page create, page rename, page delete, <code>:LOGBOOK:</code> clock, <code>((id))</code> block ref, task toggle, priority cycle, indent, outdent, move up/down, delete, favorite toggle, template insert, dated journals, clickable graph &amp; backlinks for <code>/notes</code>, <code>/journal</code>, <code>/journals</code>, <code>/agenda</code>, <code>/neighbors</code>, <code>/srs</code>, <code>/graph</code>, <code>/datalog</code>, <code>/whiteboard</code>, <code>/pdf</code>; isolated <code>/outliner</code> island</td><td>Zero cookies, Web Storage, or Service Workers</td></tr>\
<tr><td>Mobile</td><td><code>srx-mobile</code></td><td>Thin <code>OutlinerFrame</code> / <code>SrsDueUpdated</code> RPC, history back/forward, MRU recent pages, favorites &amp; <code>AllPages</code> catalog, per-page fold state, <code>/</code>/<code>[[</code>/<code>((</code>/<code>#</code> suggestions, descending journals stream, vault settings sync, declarative macro expansion, vault asset path extraction, subtree zoom breadcrumbs, child/sibling block insert, clean subtree export, secret-safe transclusion, sortable query tables, alias resolution &amp; unlinked alias discovery, namespace breadcrumbs &amp; hierarchy tree (<code>___</code> to <code>/</code>), page rename with backlink updates, page delete with broken-link count, planning &amp; property updates, <code>(namespace ...)</code>, <code>(page-property ...)</code>, <code>(page-tags ...)</code>, and structured <code>{{{{query ...}}}}</code> filters, secret-checked offline draft queue</td><td>Frozen 8-symbol C-ABI; zero <code>srx-editor</code> linkage</td></tr>\
<tr><td>CLI</td><td><code>srx</code></td><td><code>srx journal open|append --date today|yesterday|tomorrow</code>, <code>srx notes home</code>, <code>srx notes settings get|set</code>, <code>srx notes macros list|set</code>, <code>srx notes assets</code>, <code>srx notes insert-block</code>, <code>srx notes export</code>, <code>srx notes transclude</code>, <code>srx notes query --table</code>, <code>srx notes aliases</code>, <code>srx notes hierarchy</code>, <code>srx notes rename</code>, <code>srx notes delete</code>, <code>srx notes plan</code>, <code>srx notes property</code>, <code>srx notes favorites list|toggle</code>, <code>srx notes template list|apply</code>, <code>srx notes</code> (<code>datalog</code>, <code>srs</code>, <code>graph</code>, <code>whiteboard</code>, <code>pdf</code>), passive <code>srx import logseq</code></td><td>Fail-closed path confinement and read-only query lane</td></tr>\
<tr><td>TV Kiosk</td><td><code>srx-kit::tv</code></td><td>Dormant graph status KPI and read-only agenda badge (<code>INV-SURF-10</code>)</td><td>No mutable editing; <code>BlockStack</code> stays unavailable</td></tr>\
</tbody></table></div>\n\
<h2>Scope &amp; Launch</h2>\n\
<p class=\"prose\"><code>v0.1.0</code> ships dual-grammar blocks, daily journals, wiki links, backlinks, unlinked mentions (<code>&lt;= 100</code>), typed properties, flat queries (<code>&lt;= 2</code> joins), static embed cards, and passive EDN import. <code>v0.4.0</code> adds stratified <code>#+BEGIN_QUERY</code> Datalog (<code>0x0818</code>), lossless <code>.org</code> OrgOutliner parsing, integer <code>SM-2</code> SRS flashcards (<code>#card</code>), deterministic force Graph View (<code>0x081B</code>), bounded YAML Whiteboards (<code>0x081C..=0x081D</code>), immutable-PDF sidecar ink (<code>0x081E..=0x081F</code>), opt-in live embeds capped at <code>2</code>, and the <code>WASI 0.3</code> <code>outliner-extension</code> WIT world.</p>\n\
<p>{actions_html}</p>\n"
    )
}

/// Renders `/migrate/logseq/` on `--target website` (`sharbh.dev`).
pub fn render_migrate_logseq_page(resolver: &UrlResolver) -> String {
    let outliner_href = html_escape(&resolver.href("/outliner/"));
    let drill_href = html_escape(&resolver.href("/learn/play/outliner/"));
    let downloads_href = html_escape(&resolver.href("/downloads/"));
    let bench_href = html_escape(&resolver.href("/benchmarks/"));
    let arrow = icon("arrow-right");

    format!(
        "<h1>Migrate from Logseq</h1>\n\
<p class=\"lead\">Import safe Logseq vault settings from <code>logseq/config.edn</code> into pure-Rust Sharbh without running JavaScript, Clojure, or untrusted macros.</p>\n\
<h2>1. Inspect &amp; Import Passively</h2>\n\
<div class=\"code-frame cli-card\"><div class=\"code-head\"><span class=\"code-lang\">shell</span><span class=\"cli-hint\">Click command to select</span></div>\
<pre><code><span class=\"cli-line\"><span class=\"cli-cmd\">srx import logseq /path/to/vault/logseq/config.edn</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">srx import logseq /path/to/vault/logseq/config.edn --apply --json</span></span></code></pre></div>\n\
<p class=\"prose\">Run without <code>--apply</code> to preview every kept key, stripped script key, blocked shortcut, and Org-mode warning. Pass <code>--apply</code> only after you review the structured report.</p>\n\
<h2>2. Open Your Daily Journal from CLI</h2>\n\
<div class=\"code-frame cli-card\"><div class=\"code-head\"><span class=\"code-lang\">shell</span><span class=\"cli-hint\">Click command to select</span></div>\
<pre><code><span class=\"cli-line\"><span class=\"cli-cmd\">srx journal open --vault /path/to/vault</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">srx journal append --date today --vault /path/to/vault</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">srx notes home --vault /path/to/vault</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">srx notes favorites list --vault /path/to/vault</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">srx notes template list --vault /path/to/vault</span></span>\n\
<span class=\"cli-line\"><span class=\"cli-cmd\">srx notes backlinks Architecture --vault /path/to/vault</span></span></code></pre></div>\n\
<p class=\"prose\">Markdown files stay plain text on disk under <code>journals/</code> and <code>pages/</code>. Sharbh builds its local SQLite graph index only when you run a notes or outliner command.</p>\n\
<h2>3. Passive Safety Boundaries</h2>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Logseq Artifact</th><th>Sharbh Behavior</th><th>Reason</th></tr></thead><tbody>\
<tr><td><code>logseq/config.edn</code></td><td>Imported with <code>1 MiB</code>, depth <code>16</code>, and <code>2,048</code>-entry caps</td><td>Blocks parser resource exhaustion and invalid syntax</td></tr>\
<tr><td><code>:favorites</code>, <code>:default-home</code>, <code>:preferred-workflow</code>, <code>:journals-directory</code>, <code>:pages-directory</code>, <code>:journal/file-name-format</code></td><td>Imported safely into <code>.srx/logseq.toml</code></td><td>Preserves navigation, task keywords, and journal layout</td></tr>\
<tr><td><code>:custom.js</code>, <code>:custom.css</code></td><td>Stripped and reported</td><td>Prevents arbitrary script or stylesheet injection</td></tr>\
<tr><td><code>:macros</code></td><td>Safe declarative macros import into <code>[outliner.macros]</code> (cap <code>64</code>, single-pass <code>$1..$9</code>)</td><td>Unsafe HTML, script, or <code>data:</code> templates are stripped and reported</td></tr>\
<tr><td><code>:default-queries</code>, <code>:view</code> lambdas</td><td>Stripped and reported</td><td>Blocks executable Clojure view closures; use declarative <code>#+BEGIN_QUERY</code> Datalog (<code>(or)</code>, <code>(and)</code>, <code>(between ...)</code>, <code>:block/content</code>, <code>:block/namespace</code>, <code>:block/tags</code>, <code>:page/properties</code>) via <code>srx notes datalog</code></td></tr>\
<tr><td><code>SafetyCapsuleLock</code> shortcuts</td><td>Blocked during keymap import</td><td>Protects fail-closed safety chords from hijack</td></tr>\
<tr><td><code>:preferred-format :org</code></td><td>Accepted with warning</td><td>Markdown stays the default format; lossless <code>OrgOutliner</code> (<code>.org</code>) edits work across Desktop, TUI, Web, and CLI</td></tr>\
<tr><td>Raster assets (<code>assets/*.png|jpg|webp</code>)</td><td>Served safely with <code>&lt;= 10 MiB</code> cap and magic-byte checks</td><td>Blocks spoofed HTML/script payloads and symlink escapes</td></tr>\
<tr><td>SVG assets (<code>.svg</code>, <code>.svgz</code>)</td><td>Rejected in outliner renderer</td><td>Blocks active SVG script payloads on Desktop and Web</td></tr>\
</tbody></table></div>\n\
<h2>Next Steps</h2>\n\
<p><a class=\"btn btn-primary\" href=\"{outliner_href}\">Outliner Overview {arrow}</a> \
<a class=\"btn\" href=\"{drill_href}\">Outliner Drill (0 B JS) {arrow}</a> \
<a class=\"btn\" href=\"{bench_href}\">Benchmarks {arrow}</a> \
<a class=\"btn\" href=\"{downloads_href}\">Downloads {arrow}</a></p>\n"
    )
}
