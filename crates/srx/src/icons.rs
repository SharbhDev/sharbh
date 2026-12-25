//! First-party `srx icons` CLI subcommands backed by `srx-icons` (`0` added deps).

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

static ICONS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use clap::Subcommand;
use serde_json::json;
use srx_icons::{
    DefaultIconRegistry, FILE_ICON_SPECS, FileTint, IconMode, IconRegistry, IconStyle,
    NERD_V3_COMPAT_VECTORS, OpticalSize, SHARBH_PUA_END, SHARBH_PUA_START, UI_ICON_SPECS,
    is_bidi_control, lookup_file_icon, lookup_ui_icon, render_android_vector_drawable, render_svg,
    resolve_file_icon, total_file_vector_bytes, total_trinity_vector_bytes, total_ui_vector_bytes,
    unique_nerd_vector_bytes, validate_bytecode, validate_repo_icon,
};

#[derive(Debug, Subcommand)]
pub(crate) enum IconsAction {
    /// Show active icon mode, catalog totals, and packed IR footprint.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Verify bytecode, unique IDs, Apache-2.0 tags, and SVG safety.
    Check {
        #[arg(long)]
        json: bool,
    },
    /// List semantic icons by set and optional substring filter.
    List {
        #[arg(long, default_value = "all")]
        set: String,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Resolve a file or directory path with BiDi-safe demotion.
    Resolve {
        path: String,
        #[arg(long)]
        dir: bool,
        #[arg(long)]
        json: bool,
    },
    /// Render one semantic icon as SVG or Android VectorDrawable XML.
    Export {
        id: String,
        #[arg(long, default_value_t = 24)]
        size: u8,
        #[arg(long, default_value = "outline")]
        style: String,
        #[arg(long, default_value = "svg")]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Render a terminal icon specimen or an offline HTML contact sheet.
    Preview {
        #[arg(long)]
        all_modes: bool,
        #[arg(long)]
        html: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

pub(crate) fn cmd_icons(action: IconsAction, icon_mode: IconMode) -> Result<ExitCode, String> {
    match action {
        IconsAction::Status { json } => cmd_status(icon_mode, json),
        IconsAction::Check { json } => cmd_check(json),
        IconsAction::List { set, filter, json } => {
            cmd_list(&set, filter.as_deref(), icon_mode, json)
        }
        IconsAction::Resolve { path, dir, json } => cmd_resolve(&path, dir, icon_mode, json),
        IconsAction::Export {
            id,
            size,
            style,
            format,
            out,
        } => cmd_export(&id, size, &style, &format, out.as_deref()),
        IconsAction::Preview {
            all_modes,
            html,
            out,
        } => cmd_preview(all_modes, html, out.as_deref(), icon_mode),
    }
}

pub(crate) fn catalog_health_json() -> serde_json::Value {
    let reg = DefaultIconRegistry::new();
    let trinity = reg.all_specs();
    let semantic_icons = trinity.len() + UI_ICON_SPECS.len() + FILE_ICON_SPECS.len();
    let total_icons = semantic_icons + NERD_V3_COMPAT_VECTORS.len();
    let unique_ir_bytes = total_trinity_vector_bytes()
        + total_ui_vector_bytes()
        + total_file_vector_bytes()
        + unique_nerd_vector_bytes();

    let mut seen_ids = HashSet::with_capacity(semantic_icons);
    let mut ok = true;

    for (id, vector, license_tag) in trinity
        .iter()
        .map(|s| (s.id, s.vector, s.license_tag))
        .chain(
            UI_ICON_SPECS
                .iter()
                .map(|s| (s.id, s.vector, s.license_tag)),
        )
        .chain(
            FILE_ICON_SPECS
                .iter()
                .map(|s| (s.id, s.vector, s.license_tag)),
        )
    {
        if !seen_ids.insert(id) || license_tag != "Apache-2.0" || validate_bytecode(vector).is_err()
        {
            ok = false;
        }
    }
    for &(_, _, vector) in NERD_V3_COMPAT_VECTORS {
        if validate_bytecode(vector).is_err() {
            ok = false;
        }
    }

    json!({
        "ok": ok,
        "license": "Apache-2.0",
        "total_icons": total_icons,
        "semantic_icons": semantic_icons,
        "unique_ir_bytes": unique_ir_bytes,
        "embedded_svg_bytes": 0,
        "embedded_font_bytes": 0,
    })
}

fn push_preview_card(out: &mut String, set_name: &str, id: &str, label: &str, vector: &[u8]) {
    let svg = render_svg(vector, OpticalSize::Size24, IconStyle::Outline);
    let safe_id = html_escape(id);
    let safe_label = html_escape(label);
    let safe_set = html_escape(set_name);
    out.push_str("<div class=\"card\" data-q=\"");
    out.push_str(&safe_id.to_ascii_lowercase());
    out.push(' ');
    out.push_str(&safe_label.to_ascii_lowercase());
    out.push(' ');
    out.push_str(&safe_set);
    out.push_str("\"><div class=\"glyph\">");
    out.push_str(&svg);
    out.push_str("</div><div class=\"id\">");
    out.push_str(&safe_id);
    out.push_str("</div><div class=\"meta\">");
    out.push_str(&safe_set);
    out.push_str(" · ");
    out.push_str(&safe_label);
    out.push_str("</div></div>\n");
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn render_icons_preview_html() -> String {
    let reg = DefaultIconRegistry::new();
    let trinity = reg.all_specs();
    let semantic_count = trinity.len() + UI_ICON_SPECS.len() + FILE_ICON_SPECS.len();
    let mut out = String::with_capacity(180_000);
    out.push_str(
        r#"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sharbh Apache-2.0 Icon Contact Sheet</title>
<style>
:root{--bg:#0d1117;--card:#161d29;--fg:#f8fafc;--muted:#94a3b8;--border:#30363d;--sz:24px;}
html[data-theme="light"]{--bg:#ffffff;--card:#f6f8fa;--fg:#0f172a;--muted:#475569;--border:#d0d7de;}
body{margin:0;padding:24px;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg);}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;margin-bottom:20px;}
h1{margin:0;font-size:20px;}
.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center;}
input,select,button{background:var(--card);color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:6px 10px;font-size:13px;}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:10px;}
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:12px;display:flex;flex-direction:column;gap:6px;}
.card.hidden{display:none;}
.glyph svg{width:var(--sz);height:var(--sz);display:block;}
.id{font-family:ui-monospace,monospace;font-size:12px;font-weight:600;word-break:break-word;}
.meta{font-size:11px;color:var(--muted);}
</style>
</head>
<body>
<header>
<div><h1>Sharbh Clean-Room Apache-2.0 Icons</h1><div class="meta">"#,
    );
    out.push_str(&format!(
        "{semantic_count} semantic icons ({} Trinity + {} UI + {} File) · 0 B static SVG · 0 B fonts",
        trinity.len(),
        UI_ICON_SPECS.len(),
        FILE_ICON_SPECS.len()
    ));
    out.push_str(
        r#"</div></div>
<div class="controls">
<input id="q" type="search" placeholder="Filter icons...">
<select id="sz"><option value="16px">16 px</option><option value="20px">20 px</option><option value="24px" selected>24 px</option><option value="48px">48 px</option></select>
<button id="th" type="button">Toggle Theme</button>
</div>
</header>
<main class="grid">
"#,
    );
    for spec in trinity {
        push_preview_card(&mut out, "trinity", spec.id, spec.a11y_label, spec.vector);
    }
    for spec in UI_ICON_SPECS {
        push_preview_card(&mut out, "ui", spec.id, spec.a11y_label, spec.vector);
    }
    for spec in FILE_ICON_SPECS {
        push_preview_card(&mut out, "file", spec.id, spec.a11y_label, spec.vector);
    }
    out.push_str(
        r#"</main>
<script>
document.getElementById('q').addEventListener('input',e=>{const v=e.target.value.trim().toLowerCase();document.querySelectorAll('.card').forEach(c=>{c.classList.toggle('hidden',v!==''&&!c.dataset.q.includes(v));});});
document.getElementById('sz').addEventListener('change',e=>{document.documentElement.style.setProperty('--sz',e.target.value);});
document.getElementById('th').addEventListener('click',()=>{const r=document.documentElement;r.dataset.theme=r.dataset.theme==='dark'?'light':'dark';});
</script>
</body>
</html>"#,
    );
    out
}

fn cmd_preview(
    all_modes: bool,
    html: bool,
    out: Option<&Path>,
    icon_mode: IconMode,
) -> Result<ExitCode, String> {
    if html || out.is_some() {
        let doc = render_icons_preview_html();
        if let Some(dest) = out {
            write_output_atomic_nofollow(dest, doc.as_bytes())?;
            println!(
                "Wrote Sharbh icon preview ({} B) to {}",
                doc.len(),
                dest.display()
            );
        } else {
            println!("{doc}");
        }
        return Ok(ExitCode::SUCCESS);
    }

    let reg = DefaultIconRegistry::new();
    let trinity_ids = [
        "sharbh-mark",
        "verify-pass",
        "verify-fail",
        "agent-thinking",
        "shulni-lang",
        "prangri-gui",
    ];
    let ui_samples = ["git-branch", "search", "terminal", "sun", "moon"];
    let file_samples = ["Cargo.toml", "src/lib.rs", "README.md", "src"];

    println!(
        "Sharbh Icon Specimen (Apache-2.0, 734 total, icon_mode={}):",
        crate::icon_mode_slug(icon_mode)
    );
    if all_modes {
        for (label, mode) in [
            ("ASCII", IconMode::AsciiOnly),
            ("BMP", IconMode::BmpUnicode),
            ("NerdFont", IconMode::NerdFontOptIn),
        ] {
            let row: Vec<String> = trinity_ids
                .iter()
                .map(|id| format!("{} {id}", reg.text_symbol(id, mode)))
                .collect();
            println!("  {label:<10} {}", row.join("  |  "));
        }
    } else {
        let row: Vec<String> = trinity_ids
            .iter()
            .map(|id| format!("{} {id}", reg.text_symbol(id, icon_mode)))
            .collect();
        println!("  Trinity:   {}", row.join("  |  "));
    }

    let ui_row: Vec<String> = ui_samples
        .iter()
        .filter_map(|id| lookup_ui_icon(id))
        .map(|spec| {
            let sym = if icon_mode == IconMode::AsciiOnly {
                spec.tui_ascii
            } else {
                spec.tui_unicode
            };
            format!("{sym} {}", spec.id)
        })
        .collect();
    println!("  UI:        {}", ui_row.join("  |  "));

    let file_row: Vec<String> = file_samples
        .iter()
        .map(|sample| {
            let is_dir = !sample.contains('.');
            let spec = resolve_file_icon(sample, is_dir).icon.spec();
            let sym = if icon_mode == IconMode::AsciiOnly {
                spec.tui_ascii
            } else {
                spec.tui_unicode
            };
            format!("{sym} {sample} ({})", spec.id)
        })
        .collect();
    println!("  Files:     {}", file_row.join("  |  "));
    Ok(ExitCode::SUCCESS)
}

fn cmd_status(icon_mode: IconMode, as_json: bool) -> Result<ExitCode, String> {
    let reg = DefaultIconRegistry::new();
    let trinity_count = reg.all_specs().len();
    let ui_count = UI_ICON_SPECS.len();
    let file_count = FILE_ICON_SPECS.len();
    let nerd_v3_count = NERD_V3_COMPAT_VECTORS.len();
    let semantic_total = trinity_count + ui_count + file_count;
    let total = semantic_total + nerd_v3_count;

    let trinity_bytes = total_trinity_vector_bytes();
    let ui_bytes = total_ui_vector_bytes();
    let file_bytes = total_file_vector_bytes();
    let nerd_v3_unique_bytes = unique_nerd_vector_bytes();
    let unique_total_bytes = trinity_bytes + ui_bytes + file_bytes + nerd_v3_unique_bytes;
    let pua_range = format!("U+{SHARBH_PUA_START:04X}..=U+{SHARBH_PUA_END:04X}");
    let mode_slug = crate::icon_mode_slug(icon_mode);

    if as_json {
        let doc = json!({
            "icon_mode": mode_slug,
            "license": "Apache-2.0",
            "pua_range": pua_range,
            "counts": {
                "trinity": trinity_count,
                "ui": ui_count,
                "file": file_count,
                "semantic_total": semantic_total,
                "nerd_v3": nerd_v3_count,
                "total": total,
            },
            "bytes": {
                "trinity": trinity_bytes,
                "ui": ui_bytes,
                "file": file_bytes,
                "nerd_v3_unique": nerd_v3_unique_bytes,
                "unique_total_bytes": unique_total_bytes,
                "embedded_svg_bytes": 0,
                "embedded_font_bytes": 0,
            },
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
    } else {
        println!("Sharbh Icon Status (Apache-2.0, 0 B static SVG, 0 B fonts):");
        println!("  icon_mode:           {mode_slug}");
        println!("  pua_range:           {pua_range}");
        println!(
            "  semantic_icons:      {semantic_total} ({trinity_count} trinity + {ui_count} ui + {file_count} file)"
        );
        println!("  nerd_v3_icons:       {nerd_v3_count}");
        println!("  total_icons:         {total}");
        println!("  unique_ir_bytes:     {unique_total_bytes}");
    }
    Ok(ExitCode::SUCCESS)
}

struct SemanticCheckItem<'a> {
    set: &'a str,
    id: &'a str,
    vector: &'a [u8],
    license_tag: &'a str,
    tui_unicode: &'a str,
    tui_ascii: &'a str,
    a11y_label: &'a str,
}

fn check_semantic_entry(
    item: SemanticCheckItem<'_>,
    seen_ids: &mut HashSet<String>,
    issues: &mut Vec<String>,
) -> usize {
    let SemanticCheckItem {
        set,
        id,
        vector,
        license_tag,
        tui_unicode,
        tui_ascii,
        a11y_label,
    } = item;
    if !seen_ids.insert(id.to_owned()) {
        issues.push(format!("{set}:{id}: duplicate semantic icon ID"));
    }
    if license_tag != "Apache-2.0" {
        issues.push(format!(
            "{set}:{id}: unexpected license tag '{license_tag}'"
        ));
    }
    if tui_unicode.is_empty() || !tui_unicode.chars().all(|c| (c as u32) <= 0xFFFF) {
        issues.push(format!("{set}:{id}: invalid BMP Unicode fallback"));
    }
    if tui_ascii.is_empty() || !tui_ascii.chars().all(|c| c.is_ascii_graphic()) {
        issues.push(format!("{set}:{id}: invalid ASCII fallback"));
    }
    if a11y_label.trim().is_empty() {
        issues.push(format!("{set}:{id}: empty AccessKit label"));
    }

    let cmds = match validate_bytecode(vector) {
        Ok(count) => count,
        Err(err) => {
            issues.push(format!("{set}:{id}: invalid vector bytecode ({err:?})"));
            return 0;
        }
    };

    let svg = render_svg(vector, OpticalSize::Size24, IconStyle::Outline);
    let svg_name = format!("{id}.svg");
    if let Err(err) = validate_repo_icon(&svg_name, svg.as_bytes()) {
        issues.push(format!("{set}:{id}: SVG failed validator ({err:?})"));
    }
    cmds
}

fn cmd_check(as_json: bool) -> Result<ExitCode, String> {
    let reg = DefaultIconRegistry::new();
    let trinity = reg.all_specs();
    let semantic_icons = trinity.len() + UI_ICON_SPECS.len() + FILE_ICON_SPECS.len();
    let total_icons = semantic_icons + NERD_V3_COMPAT_VECTORS.len();
    let unique_bytes = total_trinity_vector_bytes()
        + total_ui_vector_bytes()
        + total_file_vector_bytes()
        + unique_nerd_vector_bytes();

    let mut seen_ids = HashSet::with_capacity(semantic_icons);
    let mut issues = Vec::new();
    let mut ir_commands = 0usize;

    for spec in trinity {
        ir_commands += check_semantic_entry(
            SemanticCheckItem {
                set: "trinity",
                id: spec.id,
                vector: spec.vector,
                license_tag: spec.license_tag,
                tui_unicode: spec.tui_unicode,
                tui_ascii: spec.tui_ascii,
                a11y_label: spec.a11y_label,
            },
            &mut seen_ids,
            &mut issues,
        );
    }
    for spec in UI_ICON_SPECS {
        ir_commands += check_semantic_entry(
            SemanticCheckItem {
                set: "ui",
                id: spec.id,
                vector: spec.vector,
                license_tag: spec.license_tag,
                tui_unicode: spec.tui_unicode,
                tui_ascii: spec.tui_ascii,
                a11y_label: spec.a11y_label,
            },
            &mut seen_ids,
            &mut issues,
        );
    }
    for spec in FILE_ICON_SPECS {
        ir_commands += check_semantic_entry(
            SemanticCheckItem {
                set: "file",
                id: spec.id,
                vector: spec.vector,
                license_tag: spec.license_tag,
                tui_unicode: spec.tui_unicode,
                tui_ascii: spec.tui_ascii,
                a11y_label: spec.a11y_label,
            },
            &mut seen_ids,
            &mut issues,
        );
    }
    for &(cp, name, vector) in NERD_V3_COMPAT_VECTORS {
        match validate_bytecode(vector) {
            Ok(cmds) => ir_commands += cmds,
            Err(err) => {
                issues.push(format!(
                    "nerd_v3:U+{cp:04X}:{name}: invalid vector bytecode ({err:?})"
                ));
            }
        }
    }

    let ok = issues.is_empty();
    if as_json {
        let doc = json!({
            "ok": ok,
            "total_icons": total_icons,
            "semantic_icons": semantic_icons,
            "ir_commands": ir_commands,
            "unique_bytes": unique_bytes,
            "issues": issues,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
    } else if ok {
        println!(
            "OK: verified {total_icons} icons ({semantic_icons} semantic, {ir_commands} IR cmds, {unique_bytes} unique B)."
        );
    } else {
        eprintln!("FAIL: icon verification found {} issue(s):", issues.len());
        for issue in &issues {
            eprintln!("  - {issue}");
        }
    }

    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn cmd_list(
    set: &str,
    filter: Option<&str>,
    icon_mode: IconMode,
    as_json: bool,
) -> Result<ExitCode, String> {
    let set_norm = set.trim().to_ascii_lowercase();
    let include_trinity = matches!(set_norm.as_str(), "all" | "trinity");
    let include_ui = matches!(set_norm.as_str(), "all" | "ui");
    let include_file = matches!(set_norm.as_str(), "all" | "file");
    if !include_trinity && !include_ui && !include_file {
        let safe_set = sanitize_terminal_text(set);
        return Err(format!(
            "Unknown icon set '{safe_set}'. Use all, trinity, ui, or file."
        ));
    }

    let filter_lc = filter.map(|f| f.trim().to_ascii_lowercase());
    let matches_filter = |id: &str, label: &str| match filter_lc.as_deref() {
        None | Some("") => true,
        Some(needle) => {
            id.to_ascii_lowercase().contains(needle) || label.to_ascii_lowercase().contains(needle)
        }
    };

    let reg = DefaultIconRegistry::new();
    let mut rows = Vec::new();

    if include_trinity {
        for spec in reg.all_specs() {
            if !matches_filter(spec.id, spec.a11y_label) {
                continue;
            }
            let pua = spec
                .tui_nerd_font
                .chars()
                .next()
                .map(|c| format!("U+{:04X}", c as u32));
            rows.push(json!({
                "set": "trinity",
                "id": spec.id,
                "symbol": reg.text_symbol(spec.id, icon_mode),
                "a11y_label": spec.a11y_label,
                "vector_bytes": spec.vector.len(),
                "pua": pua,
            }));
        }
    }
    if include_ui {
        for spec in UI_ICON_SPECS {
            if !matches_filter(spec.id, spec.a11y_label) {
                continue;
            }
            let symbol = if icon_mode == IconMode::AsciiOnly {
                spec.tui_ascii
            } else {
                spec.tui_unicode
            };
            let pua = spec.pua_codepoint.map(|cp| format!("U+{cp:04X}"));
            rows.push(json!({
                "set": "ui",
                "id": spec.id,
                "symbol": symbol,
                "a11y_label": spec.a11y_label,
                "vector_bytes": spec.vector.len(),
                "pua": pua,
            }));
        }
    }
    if include_file {
        for spec in FILE_ICON_SPECS {
            if !matches_filter(spec.id, spec.a11y_label) {
                continue;
            }
            let symbol = if icon_mode == IconMode::AsciiOnly {
                spec.tui_ascii
            } else {
                spec.tui_unicode
            };
            rows.push(json!({
                "set": "file",
                "id": spec.id,
                "symbol": symbol,
                "a11y_label": spec.a11y_label,
                "vector_bytes": spec.vector.len(),
                "pua": serde_json::Value::Null,
            }));
        }
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
        );
    } else {
        for row in &rows {
            let set_name = row["set"].as_str().unwrap_or("");
            let id = row["id"].as_str().unwrap_or("");
            let symbol = row["symbol"].as_str().unwrap_or("");
            let label = row["a11y_label"].as_str().unwrap_or("");
            let bytes = row["vector_bytes"].as_u64().unwrap_or(0);
            println!("{set_name:<8} {symbol:<4} {id:<32} {bytes:>3} B  {label}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

const fn file_tint_slug(tint: FileTint) -> &'static str {
    match tint {
        FileTint::Keyword => "keyword",
        FileTint::KeywordControl => "keyword-control",
        FileTint::Function => "function",
        FileTint::TypeName => "type-name",
        FileTint::String => "string",
        FileTint::Number => "number",
        FileTint::Constant => "constant",
        FileTint::Comment => "comment",
        FileTint::Operator => "operator",
        FileTint::Property => "property",
        FileTint::Attribute => "attribute",
        FileTint::MacroCall => "macro-call",
        FileTint::Tag => "tag",
    }
}

const fn is_invisible_or_bidi(c: char) -> bool {
    is_bidi_control(c)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if c.is_control() || is_invisible_or_bidi(c) {
            out.push('?');
        } else {
            out.push(c);
        }
    }
    out
}

fn cmd_resolve(
    path: &str,
    is_dir: bool,
    icon_mode: IconMode,
    as_json: bool,
) -> Result<ExitCode, String> {
    let resolved = resolve_file_icon(path, is_dir);
    let spec = resolved.icon.spec();
    let symbol = if icon_mode == IconMode::AsciiOnly {
        spec.tui_ascii
    } else {
        spec.tui_unicode
    };
    let tint = file_tint_slug(spec.tint);

    if as_json {
        let doc = json!({
            "path": path,
            "is_dir": is_dir,
            "icon_id": spec.id,
            "tint": tint,
            "symbol": symbol,
            "a11y_label": spec.a11y_label,
            "suspicious_name": resolved.suspicious_name,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
    } else {
        let safe_path = sanitize_terminal_text(path);
        println!(
            "{symbol} {}  (path={}, is_dir={is_dir}, tint={tint}, suspicious_name={}, label={})",
            spec.id, safe_path, resolved.suspicious_name, spec.a11y_label
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn parse_optical_size(size: u8) -> Result<OpticalSize, String> {
    match size {
        16 => Ok(OpticalSize::Size16),
        20 => Ok(OpticalSize::Size20),
        24 => Ok(OpticalSize::Size24),
        48 => Ok(OpticalSize::Size48Tv),
        _ => Err(format!(
            "Unsupported optical size '{size}'. Use 16, 20, 24, or 48."
        )),
    }
}

fn parse_icon_style(style: &str) -> Result<IconStyle, String> {
    match style.trim().to_ascii_lowercase().as_str() {
        "outline" => Ok(IconStyle::Outline),
        "filled" => Ok(IconStyle::Filled),
        _ => Err(format!(
            "Unsupported icon style '{}'. Use outline or filled.",
            sanitize_terminal_text(style)
        )),
    }
}

fn lookup_semantic_vector(id: &str) -> Option<(&'static str, &'static [u8])> {
    let reg = DefaultIconRegistry::new();
    reg.lookup(id)
        .map(|s| (s.id, s.vector))
        .or_else(|| lookup_ui_icon(id).map(|s| (s.id, s.vector)))
        .or_else(|| lookup_file_icon(id).map(|s| (s.id, s.vector)))
}

fn is_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn is_windows_reserved_device_name(segment: &str) -> bool {
    let trimmed = segment.trim_end_matches([' ', '.']);
    let stem = trimmed.split('.').next().unwrap_or("");
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn ensure_safe_output_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("Output path cannot be empty.".to_owned());
    }
    let Some(raw) = path.to_str() else {
        return Err("Output path must be valid UTF-8.".to_owned());
    };
    if raw.ends_with('/') || raw.ends_with('\\') {
        return Err("Output path must name a file, not a directory.".to_owned());
    }
    if raw
        .chars()
        .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err(
            "Output path must not contain control, BiDi, or invisible characters.".to_owned(),
        );
    }
    if path.file_name().is_none() {
        return Err("Output path must include a file name.".to_owned());
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err("Output path must not contain parent traversal ('..').".to_owned());
            }
            Component::Normal(seg) => {
                if let Some(name) = seg.to_str()
                    && is_windows_reserved_device_name(name)
                {
                    return Err(format!(
                        "Output path contains reserved device name '{}'.",
                        sanitize_terminal_text(name)
                    ));
                }
            }
            _ => {}
        }
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        for ancestor in parent.ancestors() {
            if ancestor.as_os_str().is_empty() || is_system_root_symlink(ancestor) {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(ancestor)
                && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
            {
                return Err(format!(
                    "Parent ancestor '{}' must be a regular non-symlink directory.",
                    ancestor.display()
                ));
            }
        }
    }

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to write through symlink '{}'.",
                path.display()
            ));
        }
        if meta.file_type().is_dir() {
            return Err(format!("Output path '{}' is a directory.", path.display()));
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "Output path '{}' must be a regular file.",
                path.display()
            ));
        }
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && fs::symlink_metadata(parent).is_err()
    {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed to create output directory '{}': {e}",
                parent.display()
            )
        })?;
    }

    Ok(())
}

fn cmd_export(
    id: &str,
    size: u8,
    style: &str,
    format: &str,
    out: Option<&Path>,
) -> Result<ExitCode, String> {
    let optical = parse_optical_size(size)?;
    let icon_style = parse_icon_style(style)?;
    let format_norm = format.trim().to_ascii_lowercase();
    let (canonical_id, vector) = lookup_semantic_vector(id)
        .ok_or_else(|| format!("Unknown icon ID '{}'.", sanitize_terminal_text(id)))?;

    let payload = match format_norm.as_str() {
        "svg" => {
            let svg = render_svg(vector, optical, icon_style);
            let name = format!("{canonical_id}.svg");
            validate_repo_icon(&name, svg.as_bytes())
                .map_err(|err| format!("Rendered SVG failed validation ({err:?})."))?;
            svg
        }
        "android" => render_android_vector_drawable(vector, optical, icon_style),
        _ => {
            return Err(format!(
                "Unsupported export format '{}'. Use svg or android.",
                sanitize_terminal_text(format)
            ));
        }
    };

    if let Some(dest) = out {
        write_output_atomic_nofollow(dest, payload.as_bytes())?;
        println!(
            "Wrote {canonical_id} ({} B) to {}",
            payload.len(),
            dest.display()
        );
    } else {
        println!("{payload}");
    }

    Ok(ExitCode::SUCCESS)
}

fn write_output_atomic_nofollow(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    ensure_safe_output_path(dest)?;
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("srx-icons-out");
    let seq = ICONS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600)
            .custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("Failed to create temporary '{}': {e}", tmp.display()))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed to write '{}': {err}", dest.display()));
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(dest)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "Refusing to overwrite non-regular or symlink target '{}'.",
            dest.display()
        ));
    }
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed to commit '{}': {err}", dest.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_output_atomic_nofollow_writes_cleanly_and_rejects_symlinks() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("srx-icons-atomic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

        let dest = dir.join("preview.svg");
        write_output_atomic_nofollow(&dest, b"<svg/>")?;
        let read_back = fs::read_to_string(&dest).map_err(|e| e.to_string())?;
        assert_eq!(read_back, "<svg/>");

        let leftover = fs::read_dir(&dir)
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().contains(".tmp."));
        assert!(!leftover);

        #[cfg(unix)]
        {
            let link = dir.join("link.svg");
            std::os::unix::fs::symlink(&dest, &link).map_err(|e| e.to_string())?;
            assert!(write_output_atomic_nofollow(&link, b"<svg/>").is_err());
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn ensure_safe_output_path_rejects_traversal_invisibles_reserved_and_symlink_ancestors()
    -> Result<(), String> {
        assert!(ensure_safe_output_path(Path::new("")).is_err());
        assert!(ensure_safe_output_path(Path::new("../escape.svg")).is_err());
        assert!(ensure_safe_output_path(Path::new("dir/")).is_err());
        assert!(ensure_safe_output_path(Path::new("bad\u{200B}name.svg")).is_err());
        assert!(ensure_safe_output_path(Path::new("bad\u{E0041}tag.svg")).is_err());
        assert!(ensure_safe_output_path(Path::new("CON")).is_err());
        assert!(ensure_safe_output_path(Path::new("out/nul.svg")).is_err());

        assert_eq!(
            sanitize_terminal_text("ok\x1b[31m\u{200B}\u{E0041}"),
            "ok?[31m??"
        );

        #[cfg(unix)]
        {
            let base = std::env::temp_dir().join(format!("srx-icons-anc-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let real_dir = base.join("real");
            let link_dir = base.join("link");
            fs::create_dir_all(&real_dir).map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(&real_dir, &link_dir).map_err(|e| e.to_string())?;
            assert!(
                write_output_atomic_nofollow(&link_dir.join("nested").join("out.svg"), b"<svg/>")
                    .is_err()
            );
            let _ = fs::remove_dir_all(&base);
        }
        Ok(())
    }
}
