use std::fs;
use std::path::Path;

pub fn run(repo_root: &Path) -> Result<(), String> {
    let mut errors = Vec::new();
    check_no_shell_scripts(repo_root, &mut errors);
    check_github_script_policy(repo_root, &mut errors);
    check_toml_files(repo_root, &mut errors);
    check_workspace_hygiene(repo_root, &mut errors);
    check_cleanroom_assets(repo_root, &mut errors);
    check_wxs_manifest(repo_root, &mut errors);
    check_brand_svgs(repo_root, &mut errors);
    check_git_hooks(repo_root, &mut errors);
    check_allowed_signers(repo_root, &mut errors);
    check_gitmodules_allowlist(repo_root, &mut errors);
    check_zero_entitlement_boundary(repo_root, &mut errors);
    check_trinity_nx_parity(repo_root, &mut errors);
    match crate::release::check_version_consistency(repo_root) {
        Ok(ver_errors) => errors.extend(ver_errors),
        Err(e) => errors.push(e),
    }

    if !errors.is_empty() {
        for err in &errors {
            eprintln!("ERROR: {err}");
        }
        return Err(format!("Validation failed with {} error(s).", errors.len()));
    }
    println!(
        "OK: pure-Rust layout, TOML configs, workspace hygiene, clean-room assets, WiX manifest, brand SVGs, hooks, and zero-entitlement boundary validated."
    );
    Ok(())
}

const MAX_WALK_DEPTH: usize = 64;

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn check_no_shell_scripts(repo_root: &Path, errors: &mut Vec<String>) {
    let mut forbidden = Vec::new();
    for dir_name in ["scripts", "benches"] {
        let dir = repo_root.join(dir_name);
        if !dir.is_dir() {
            continue;
        }
        walk_forbidden_scripts(repo_root, &dir, 0, &mut forbidden, errors);
    }
    forbidden.sort();
    for rel in forbidden {
        errors.push(format!(
            "Forbidden shell or PowerShell script '{rel}'. Use pure Rust in crates/srx-xtask."
        ));
    }
}

fn walk_forbidden_scripts(
    repo_root: &Path,
    dir: &Path,
    depth: usize,
    forbidden: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    if depth > MAX_WALK_DEPTH {
        errors.push(format!(
            "Directory nesting exceeded {MAX_WALK_DEPTH} under {}",
            dir.display()
        ));
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        errors.push(format!("Cannot read {}", dir.display()));
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            walk_forbidden_scripts(repo_root, &path, depth + 1, forbidden, errors);
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name.ends_with(".sh") || name.ends_with(".bash") || name.ends_with(".ps1") {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            forbidden.push(rel);
        }
    }
}

fn check_workspace_hygiene(repo_root: &Path, errors: &mut Vec<String>) {
    let root_manifest = repo_root.join("Cargo.toml");
    if root_manifest.is_file()
        && let Ok(content) = fs::read_to_string(&root_manifest)
        && content.contains("[workspace]")
    {
        for required in [
            "edition = \"2024\"",
            "rust-version = \"1.92.0\"",
            "license = \"Apache-2.0\"",
            "unsafe_code = \"forbid\"",
        ] {
            if !content.contains(required) {
                errors.push(format!(
                    "Root Cargo.toml must declare `{required}` (P-01/P-11)."
                ));
            }
        }
    }

    let crates_dir = repo_root.join("crates");
    match fs::symlink_metadata(&crates_dir) {
        Ok(m) if m.file_type().is_symlink() => {
            errors.push("Symlinked crates/ directory is forbidden.".to_owned());
            return;
        }
        Ok(m) if !m.file_type().is_dir() => return,
        Err(_) => return,
        Ok(_) => {}
    }
    let Ok(entries) = fs::read_dir(&crates_dir) else {
        errors.push(format!("Cannot read {}", crates_dir.display()));
        return;
    };
    const UNSAFE_DENY_ALLOWLIST: &[&str] = &[
        "srx-proto-sys",
        "srx-pty-sys",
        "srx-sandbox-sys",
        "srx-pqc-sys",
        "srx-arcade-sys",
        "srx-island-sys",
        "srx-mobile",
    ];
    let mut crate_dirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let rel = path.strip_prefix(repo_root).unwrap_or(&path).display();
        let Ok(ft) = entry.file_type() else {
            errors.push(format!("Cannot inspect file type for {rel}."));
            continue;
        };
        if ft.is_symlink() {
            errors.push(format!("Symlinked crate entry '{rel}' is forbidden."));
            continue;
        }
        if !ft.is_dir() {
            continue;
        }
        let manifest = path.join("Cargo.toml");
        let manifest_rel = manifest
            .strip_prefix(repo_root)
            .unwrap_or(&manifest)
            .display();
        match fs::symlink_metadata(&manifest) {
            Ok(m) if m.file_type().is_symlink() => {
                errors.push(format!("Symlinked manifest '{manifest_rel}' is forbidden."));
            }
            Ok(m) if m.file_type().is_file() => {
                crate_dirs.push(path);
            }
            Ok(_) => {
                errors.push(format!(
                    "Non-regular manifest '{manifest_rel}' is forbidden."
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                errors.push(format!("Cannot inspect manifest '{manifest_rel}': {e}."));
            }
        }
    }
    crate_dirs.sort();
    for dir in crate_dirs {
        let crate_name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        let manifest_path = dir.join("Cargo.toml");
        let Ok(content) = fs::read_to_string(&manifest_path) else {
            errors.push(format!("Cannot read crates/{crate_name}/Cargo.toml."));
            continue;
        };
        let normalized: String = content
            .lines()
            .map(strip_toml_comment)
            .collect::<Vec<_>>()
            .join("\n")
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let has_unsafe_allow = normalized.contains("unsafe_code=\"allow\"")
            || normalized.contains("unsafe_code='allow'")
            || normalized.contains("unsafe_code={level=\"allow\"")
            || normalized.contains("unsafe_code={level='allow'");
        let has_unsafe_warn = normalized.contains("unsafe_code=\"warn\"")
            || normalized.contains("unsafe_code='warn'")
            || normalized.contains("unsafe_code={level=\"warn\"")
            || normalized.contains("unsafe_code={level='warn'");
        let has_unsafe_deny = normalized.contains("unsafe_code=\"deny\"")
            || normalized.contains("unsafe_code='deny'")
            || normalized.contains("unsafe_code={level=\"deny\"")
            || normalized.contains("unsafe_code={level='deny'");
        let has_unsafe_forbid = normalized.contains("unsafe_code=\"forbid\"")
            || normalized.contains("unsafe_code='forbid'")
            || normalized.contains("unsafe_code={level=\"forbid\"")
            || normalized.contains("unsafe_code={level='forbid'");
        let has_workspace_lints = has_workspace_lints_table(&content);

        if UNSAFE_DENY_ALLOWLIST.contains(&crate_name.as_str()) {
            if has_unsafe_allow
                || has_unsafe_warn
                || (!has_workspace_lints && !has_unsafe_deny && !has_unsafe_forbid)
            {
                errors.push(format!(
                    "FFI crate 'crates/{crate_name}/Cargo.toml' must inherit `[lints] workspace = true` or set `unsafe_code = \"deny\"` or `\"forbid\"`."
                ));
            }
        } else {
            if has_unsafe_allow || has_unsafe_warn || has_unsafe_deny {
                errors.push(format!(
                    "Crate 'crates/{crate_name}/Cargo.toml' must not weaken `unsafe_code` (expected workspace forbid)."
                ));
            }
            if !has_workspace_lints && !has_unsafe_forbid {
                errors.push(format!(
                    "Crate 'crates/{crate_name}/Cargo.toml' must inherit `[lints] workspace = true` or declare `unsafe_code = \"forbid\"`."
                ));
            }
        }
    }
}

fn has_workspace_lints_table(toml: &str) -> bool {
    let mut in_lints = false;
    for raw in toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_lints = line == "[lints]";
            continue;
        }
        let compact: String = line.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if in_lints && compact == "workspace=true" {
            return true;
        }
    }
    false
}

fn check_cleanroom_assets(repo_root: &Path, errors: &mut Vec<String>) {
    const SKIP_DIRS: &[&str] = &[
        ".git",
        "target",
        "dist",
        ".srx",
        "shulni",
        "prangri",
        "gateway",
        "hub",
        "catalog",
        "node_modules",
    ];
    const BANNED_EXTS: &[&str] = &[
        "pdf", "ttf", "otf", "woff", "woff2", "pptx", "mp4", "webm", "opus", "mp3", "wav",
    ];
    let mut banned_files = Vec::new();
    walk_cleanroom_files(
        repo_root,
        repo_root,
        0,
        SKIP_DIRS,
        BANNED_EXTS,
        &mut banned_files,
    );
    banned_files.sort();
    for rel in banned_files {
        errors.push(format!(
            "Forbidden binary asset '{rel}' (PDF, font, deck, audio, and video binaries are excluded from Git under P-01/P-06)."
        ));
    }

    let deny_path = repo_root.join("deny.toml");
    if deny_path.is_file()
        && let Ok(content) = fs::read_to_string(&deny_path)
    {
        let active: String = content
            .lines()
            .map(strip_toml_comment)
            .collect::<Vec<_>>()
            .join("\n");
        if active.contains("[bans]") {
            if !active.contains("unknown-git = \"deny\"") {
                errors.push("deny.toml must enforce `unknown-git = \"deny\"` (P-01).".to_owned());
            }
            for crate_name in [
                "openssl-sys",
                "native-tls",
                "onig",
                "uniffi",
                "cbindgen",
                "mupdf",
                "espeak-rs",
                "gtk4-sys",
                "webkit2gtk-sys",
                "fltk-sys",
            ] {
                let needle = format!("crate = \"{crate_name}\"");
                if !active.contains(&needle) {
                    errors.push(format!("deny.toml [bans] must deny `{crate_name}` (P-01)."));
                }
            }
            if !active.contains("crate = \"zlib-rs\", allow = [\"Zlib\"]") {
                errors.push(
                    "deny.toml must scope `zlib-rs` strictly to `allow = [\"Zlib\"]` (P-01)."
                        .to_owned(),
                );
            }
        }
    }
}

fn walk_cleanroom_files(
    repo_root: &Path,
    dir: &Path,
    depth: usize,
    skip_dirs: &[&str],
    banned_exts: &[&str],
    out: &mut Vec<String>,
) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if skip_dirs.contains(&name) || path.join(".git").exists() {
                continue;
            }
            walk_cleanroom_files(repo_root, &path, depth + 1, skip_dirs, banned_exts, out);
        } else if file_type.is_file()
            && let Some(ext) = path.extension().and_then(|e| e.to_str())
            && banned_exts.contains(&ext.to_ascii_lowercase().as_str())
        {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

fn check_toml_files(repo_root: &Path, errors: &mut Vec<String>) {
    for rel in [
        "VERSION",
        "deny.toml",
        ".srx/ste-glossary.toml",
        "rust-toolchain.toml",
    ] {
        let path = repo_root.join(rel);
        let Ok(content) = fs::read_to_string(&path) else {
            errors.push(format!("Missing or unreadable file '{rel}'."));
            continue;
        };
        if content.trim().is_empty() {
            errors.push(format!("File '{rel}' is empty."));
            continue;
        }
        if rel.ends_with(".toml")
            && let Err(msg) = check_toml_balance(&content)
        {
            errors.push(format!("Invalid TOML structure in '{rel}': {msg}"));
        }
    }
}

fn check_toml_balance(text: &str) -> Result<(), String> {
    let mut bracket_depth: i32 = 0;
    let mut brace_depth: i32 = 0;
    let mut in_ml_basic = false;
    let mut in_ml_literal = false;
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let bytes = raw_line.as_bytes();
        let mut i = 0;
        let mut in_basic = false;
        let mut in_literal = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_ml_basic {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if i + 2 < bytes.len() && b == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"'
                {
                    in_ml_basic = false;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            if in_ml_literal {
                if i + 2 < bytes.len()
                    && b == b'\''
                    && bytes[i + 1] == b'\''
                    && bytes[i + 2] == b'\''
                {
                    in_ml_literal = false;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            if in_basic {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_basic = false;
                }
                i += 1;
                continue;
            }
            if in_literal {
                if b == b'\'' {
                    in_literal = false;
                }
                i += 1;
                continue;
            }
            if b == b'#' {
                break;
            }
            if b == b'"' {
                if i + 2 < bytes.len() && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                    in_ml_basic = true;
                    i += 3;
                    continue;
                }
                in_basic = true;
            } else if b == b'\'' {
                if i + 2 < bytes.len() && bytes[i + 1] == b'\'' && bytes[i + 2] == b'\'' {
                    in_ml_literal = true;
                    i += 3;
                    continue;
                }
                in_literal = true;
            } else if b == b'[' {
                bracket_depth += 1;
            } else if b == b']' {
                bracket_depth -= 1;
                if bracket_depth < 0 {
                    return Err(format!("unmatched ']' at line {line_no}"));
                }
            } else if b == b'{' {
                brace_depth += 1;
            } else if b == b'}' {
                brace_depth -= 1;
                if brace_depth < 0 {
                    return Err(format!("unmatched '}}' at line {line_no}"));
                }
            }
            i += 1;
        }
        if in_basic || in_literal {
            return Err(format!("unclosed quote at line {line_no}"));
        }
    }
    if in_ml_basic || in_ml_literal {
        return Err("unclosed multiline string".to_owned());
    }
    if bracket_depth != 0 {
        return Err("unclosed '['".to_owned());
    }
    if brace_depth != 0 {
        return Err("unclosed '{'".to_owned());
    }
    Ok(())
}

fn check_wxs_manifest(repo_root: &Path, errors: &mut Vec<String>) {
    let rel = "scripts/sharbh.wxs";
    let path = repo_root.join(rel);
    let Ok(content) = fs::read_to_string(&path) else {
        errors.push(format!("Missing or unreadable WiX manifest '{rel}'."));
        return;
    };
    let trimmed = content.trim();
    if !trimmed.contains("<Wix") || !trimmed.contains("</Wix>") {
        errors.push(format!(
            "WiX manifest '{rel}' must contain <Wix> and </Wix> tags."
        ));
    }
    if crate::package::has_desktop_crates(repo_root) {
        for bin in crate::package::V01_DESKTOP_BINS {
            let needle = format!("$(var.SourceDir)\\{bin}.exe");
            if !content.contains(&needle) {
                errors.push(format!(
                    "WiX manifest '{rel}' is missing desktop binary '{bin}.exe'."
                ));
            }
        }
        for font in crate::package::DESKTOP_SIDECAR_FONT_FILES {
            let needle = format!("$(var.SourceDir)\\fonts\\{font}");
            if !content.contains(&needle) {
                errors.push(format!(
                    "WiX manifest '{rel}' is missing sidecar font 'fonts\\{font}'."
                ));
            }
        }
    }
}

fn check_brand_svgs(repo_root: &Path, errors: &mut Vec<String>) {
    let dir = repo_root.join("brand/assets");
    if !dir.is_dir() {
        errors.push("Missing brand/assets directory.".to_owned());
        return;
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        errors.push("Cannot read brand/assets directory.".to_owned());
        return;
    };
    let mut svgs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("svg") {
            svgs.push(path);
        }
    }
    svgs.sort();
    if svgs.is_empty() {
        errors.push("No SVG files found in brand/assets.".to_owned());
        return;
    }
    for path in svgs {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown.svg");
        let Ok(content) = fs::read_to_string(&path) else {
            errors.push(format!("Cannot read brand/assets/{name}."));
            continue;
        };
        let trimmed = content.trim();
        let has_open = trimmed.starts_with("<svg")
            || (trimmed.starts_with("<?xml") && trimmed.contains("<svg"));
        let has_close = trimmed.ends_with("</svg>");
        if !has_open || !has_close {
            errors.push(format!(
                "Invalid SVG wrapper in brand/assets/{name} (expected <svg ...>...</svg>)."
            ));
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        for forbidden in [
            "<script",
            "<!doctype",
            "<!entity",
            "<!element",
            "<![cdata[",
            "<foreignobject",
            "javascript:",
            "vbscript:",
            "<?xml-stylesheet",
        ] {
            if lower.contains(forbidden) {
                errors.push(format!(
                    "Forbidden SVG construct '{forbidden}' in brand/assets/{name}."
                ));
            }
        }
        if has_inline_svg_event_handler(&lower) {
            errors.push(format!(
                "Forbidden inline SVG event handler in brand/assets/{name}."
            ));
        }
    }
}

fn has_inline_svg_event_handler(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if (bytes[i].is_ascii_whitespace() || matches!(bytes[i], b'/' | b'"' | b'\''))
            && bytes[i + 1] == b'o'
            && bytes[i + 2] == b'n'
        {
            let mut j = i + 3;
            let start = j;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            let after_ident = j;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if after_ident > start && bytes.get(j) == Some(&b'=') {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn check_git_hooks(repo_root: &Path, errors: &mut Vec<String>) {
    for name in crate::hook::HOOK_NAMES {
        let rel = format!(".githooks/{name}");
        let path = repo_root.join(&rel);
        let Ok(content) = fs::read_to_string(&path) else {
            errors.push(format!("Missing Git hook '{rel}'."));
            continue;
        };
        if !content.contains("cargo xtask hook") && !content.contains("srx-xtask hook") {
            errors.push(format!(
                "Git hook '{rel}' must delegate to 'cargo xtask hook' or 'srx-xtask hook'."
            ));
        }
    }
}

fn check_allowed_signers(repo_root: &Path, errors: &mut Vec<String>) {
    let path = repo_root.join(".srx/allowed_signers");
    let Ok(meta) = fs::symlink_metadata(&path) else {
        errors.push("Missing required .srx/allowed_signers file.".to_owned());
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        errors.push(".srx/allowed_signers must be a regular file (not a symlink).".to_owned());
        return;
    }
    let Ok(content) = fs::read_to_string(&path) else {
        errors.push("Cannot read .srx/allowed_signers.".to_owned());
        return;
    };
    if content.to_ascii_lowercase().contains("private key") {
        errors.push(".srx/allowed_signers must never contain a private key.".to_owned());
    }
    if content
        .chars()
        .any(|c| (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || is_bidi_control(c))
    {
        errors.push(
            ".srx/allowed_signers must not contain control or Unicode BiDi characters.".to_owned(),
        );
    }
    for required in ["sarvex@sharbh", "namespaces=\"file,git\"", "ssh-ed25519 "] {
        if !content.contains(required) {
            errors.push(format!(
                ".srx/allowed_signers missing required entry '{required}'."
            ));
        }
    }
}

pub const ALLOWED_SUBMODULES: &[(&str, &str)] = &[
    ("shulni", "https://github.com/SharbhDev/shulni.git"),
    ("prangri", "https://github.com/SharbhDev/prangri.git"),
    ("gateway", "https://github.com/SharbhDev/gateway.git"),
    ("hub", "https://github.com/SharbhDev/hub.git"),
    ("catalog", "https://github.com/SharbhDev/catalog.git"),
];

pub fn check_gitmodules_allowlist(repo_root: &Path, errors: &mut Vec<String>) {
    let path = repo_root.join(".gitmodules");
    let Ok(content) = fs::read_to_string(&path) else {
        return;
    };
    let mut current_name: Option<String> = None;
    let mut current_path: Option<String> = None;
    let mut current_url: Option<String> = None;
    let mut found: Vec<(String, String, String)> = Vec::new();
    let flush = |name: &mut Option<String>,
                 spath: &mut Option<String>,
                 url: &mut Option<String>,
                 out: &mut Vec<(String, String, String)>| {
        if let Some(n) = name.take() {
            out.push((
                n,
                spath.take().unwrap_or_default(),
                url.take().unwrap_or_default(),
            ));
        }
    };
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("[submodule \"")
            && let Some(name) = rest.strip_suffix("\"]")
        {
            flush(
                &mut current_name,
                &mut current_path,
                &mut current_url,
                &mut found,
            );
            current_name = Some(name.to_owned());
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "path" => current_path = Some(val.to_owned()),
                "url" => current_url = Some(val.to_owned()),
                _ => {}
            }
        }
    }
    flush(
        &mut current_name,
        &mut current_path,
        &mut current_url,
        &mut found,
    );
    for (name, spath, url) in &found {
        let allowed = ALLOWED_SUBMODULES
            .iter()
            .any(|(an, au)| an == name && an == spath && au == url);
        if !allowed {
            errors.push(format!(
                "Disallowed submodule '{name}' (path='{spath}', url='{url}') in .gitmodules."
            ));
        }
    }
}

#[cfg(test)]
mod gitmodules_tests {
    use super::check_gitmodules_allowlist;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn allows_only_sharbhdev_https_submodules() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-gm-test-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(&dir)?;
        fs::write(
            dir.join(".gitmodules"),
            "[submodule \"shulni\"]\n  path = shulni\n  url = https://github.com/SharbhDev/shulni.git\n",
        )?;
        let mut errs = Vec::new();
        check_gitmodules_allowlist(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        fs::write(
            dir.join(".gitmodules"),
            "[submodule \"zed\"]\n  path = zed\n  url = https://github.com/zed-industries/zed.git\n",
        )?;
        let mut errs = Vec::new();
        check_gitmodules_allowlist(&dir, &mut errs);
        assert_eq!(errs.len(), 1);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

const PROHIBITED_ENTITLEMENT_TOKENS: &[&str] = &[
    "sharbh-enterprise",
    "check_entitlement",
    "license_expiry",
    "license_key_expired",
    "LicenseEnforcer",
    "MeterUsage",
    "RegisterUsage",
];

const ZERO_ENTITLEMENT_SUBMODULES: &[&str] = &["shulni", "prangri", "gateway", "hub", "catalog"];
const SELF_VALIDATOR_RELPATHS: &[&str] = &[
    "crates/srx-xtask/src/validate.rs",
    "shulni/crates/sn-xtask/src/gates.rs",
    "prangri/crates/pn-xtask/src/gates.rs",
];

pub fn check_zero_entitlement_boundary(repo_root: &Path, errors: &mut Vec<String>) {
    check_zero_entitlement_tree(repo_root, repo_root, errors);
    for sub in ZERO_ENTITLEMENT_SUBMODULES {
        let sub_root = repo_root.join(sub);
        if is_non_empty_dir(&sub_root) {
            check_zero_entitlement_tree(repo_root, &sub_root, errors);
        }
    }
}

fn is_non_empty_dir(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    fs::read_dir(path)
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

fn check_zero_entitlement_tree(repo_root: &Path, tree_root: &Path, errors: &mut Vec<String>) {
    let root_manifest = tree_root.join("Cargo.toml");
    if root_manifest.is_file()
        && let Ok(text) = fs::read_to_string(&root_manifest)
        && text.contains("sharbh-enterprise")
    {
        let rel = root_manifest
            .strip_prefix(repo_root)
            .unwrap_or(&root_manifest)
            .display();
        errors.push(format!(
            "Prohibited reference to 'sharbh-enterprise' in {rel}."
        ));
    }

    let crates_dir = tree_root.join("crates");
    match fs::symlink_metadata(&crates_dir) {
        Ok(m) if m.file_type().is_symlink() => {
            let rel = crates_dir
                .strip_prefix(repo_root)
                .unwrap_or(&crates_dir)
                .display();
            errors.push(format!("Symlinked crates directory '{rel}' is forbidden."));
        }
        Ok(m) if m.file_type().is_dir() => {
            for manifest in read_crate_manifests(repo_root, &crates_dir, errors) {
                if let Ok(text) = fs::read_to_string(&manifest)
                    && text.contains("sharbh-enterprise")
                {
                    let rel = manifest
                        .strip_prefix(repo_root)
                        .unwrap_or(&manifest)
                        .display();
                    errors.push(format!(
                        "Prohibited reference to 'sharbh-enterprise' in {rel}."
                    ));
                }
            }
            walk_zero_entitlement_rs(repo_root, &crates_dir, &crates_dir, false, 0, errors);
        }
        _ => {}
    }

    let root_src = tree_root.join("src");
    if root_src.is_dir() {
        walk_zero_entitlement_rs(repo_root, &root_src, &root_src, true, 0, errors);
    }
}

fn read_crate_manifests(
    repo_root: &Path,
    crates_dir: &Path,
    errors: &mut Vec<String>,
) -> Vec<std::path::PathBuf> {
    let mut manifests = Vec::new();
    let Ok(entries) = fs::read_dir(crates_dir) else {
        return manifests;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let rel = path.strip_prefix(repo_root).unwrap_or(&path).display();
        let Ok(ft) = entry.file_type() else {
            errors.push(format!("Cannot inspect file type for {rel}."));
            continue;
        };
        if ft.is_symlink() {
            errors.push(format!("Symlinked crate entry '{rel}' is forbidden."));
            continue;
        }
        if !ft.is_dir() {
            continue;
        }
        let manifest = path.join("Cargo.toml");
        let manifest_rel = manifest
            .strip_prefix(repo_root)
            .unwrap_or(&manifest)
            .display();
        match fs::symlink_metadata(&manifest) {
            Ok(m) if m.file_type().is_symlink() => {
                errors.push(format!("Symlinked manifest '{manifest_rel}' is forbidden."));
            }
            Ok(m) if m.file_type().is_file() => {
                manifests.push(manifest);
            }
            Ok(_) => {
                errors.push(format!(
                    "Non-regular manifest '{manifest_rel}' is forbidden."
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                errors.push(format!("Cannot inspect manifest '{manifest_rel}': {e}."));
            }
        }
    }
    manifests.sort();
    manifests
}

fn is_self_validator(repo_root: &Path, path: &Path) -> bool {
    SELF_VALIDATOR_RELPATHS
        .iter()
        .any(|rel| path == repo_root.join(rel))
}

fn walk_zero_entitlement_rs(
    repo_root: &Path,
    scan_root: &Path,
    dir: &Path,
    already_in_src: bool,
    depth: usize,
    errors: &mut Vec<String>,
) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("target") {
                continue;
            }
            walk_zero_entitlement_rs(
                repo_root,
                scan_root,
                &path,
                already_in_src,
                depth + 1,
                errors,
            );
            continue;
        }
        if !meta.is_file() || path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        if is_self_validator(repo_root, &path) {
            continue;
        }
        if !already_in_src {
            let Ok(rel) = path.strip_prefix(scan_root) else {
                continue;
            };
            if !rel.components().any(|c| c.as_os_str() == "src") {
                continue;
            }
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for token in PROHIBITED_ENTITLEMENT_TOKENS {
            if text.contains(token) {
                let display = path.strip_prefix(repo_root).unwrap_or(&path).display();
                errors.push(format!(
                    "Prohibited commercial entitlement token '{token}' in {display}."
                ));
            }
        }
    }
}

fn check_trinity_nx_parity(repo_root: &Path, errors: &mut Vec<String>) {
    const CANON_CSS: &str = "crates/srx-site/assets/nx.css";
    const CANON_RS: &str = "crates/srx-site/src/nx.rs";
    let Ok(canon_css) = fs::read(repo_root.join(CANON_CSS)) else {
        return;
    };
    let Ok(canon_rs) = fs::read(repo_root.join(CANON_RS)) else {
        return;
    };
    let targets: &[(&str, &str, &str)] = &[
        (
            "prangri/Cargo.toml",
            "prangri/crates/pn-site/assets/nx.css",
            "prangri/crates/pn-site/src/core/nx.rs",
        ),
        (
            "shulni/Cargo.toml",
            "shulni/crates/sn-site/assets/nx.css",
            "shulni/crates/sn-site/src/nx.rs",
        ),
    ];
    for &(sentinel, css_rel, rs_rel) in targets {
        if !repo_root.join(sentinel).is_file() {
            continue;
        }
        match fs::read(repo_root.join(css_rel)) {
            Ok(bytes) if bytes == canon_css => {}
            Ok(_) => errors.push(format!(
                "Cross-Trinity nx.css drift: '{css_rel}' differs from '{CANON_CSS}'."
            )),
            Err(e) => errors.push(format!("Cannot read '{css_rel}': {e}")),
        }
        match fs::read(repo_root.join(rs_rel)) {
            Ok(bytes) if bytes == canon_rs => {}
            Ok(_) => errors.push(format!(
                "Cross-Trinity nx.rs drift: '{rs_rel}' differs from '{CANON_RS}'."
            )),
            Err(e) => errors.push(format!("Cannot read '{rs_rel}': {e}")),
        }
    }
}

#[cfg(test)]
mod trinity_nx_parity_tests {
    use super::check_trinity_nx_parity;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn nx_parity_passes_on_match_and_detects_drift() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-nx-parity-{}",
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(dir.join("crates/srx-site/assets"))?;
        fs::create_dir_all(dir.join("crates/srx-site/src"))?;
        fs::write(dir.join("crates/srx-site/assets/nx.css"), b".nx{}\n")?;
        fs::write(dir.join("crates/srx-site/src/nx.rs"), b"pub fn ok() {}\n")?;

        // Skips uninitialized submodules cleanly.
        let mut errs = Vec::new();
        check_trinity_nx_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Matching submodule copies pass.
        fs::create_dir_all(dir.join("prangri/crates/pn-site/assets"))?;
        fs::create_dir_all(dir.join("prangri/crates/pn-site/src/core"))?;
        fs::write(dir.join("prangri/Cargo.toml"), "[workspace]\n")?;
        fs::write(dir.join("prangri/crates/pn-site/assets/nx.css"), b".nx{}\n")?;
        fs::write(
            dir.join("prangri/crates/pn-site/src/core/nx.rs"),
            b"pub fn ok() {}\n",
        )?;
        let mut errs = Vec::new();
        check_trinity_nx_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Drifted copy fails loudly.
        fs::write(
            dir.join("prangri/crates/pn-site/assets/nx.css"),
            b".drift{}\n",
        )?;
        let mut errs = Vec::new();
        check_trinity_nx_parity(&dir, &mut errs);
        assert_eq!(errs.len(), 1, "expected 1 error, got: {errs:?}");
        assert!(errs[0].contains("nx.css drift"));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

#[cfg(test)]
mod zero_entitlement_tests {
    use super::check_zero_entitlement_boundary;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn enforces_zero_entitlement_boundary() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-ze-test-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        let clean_src = dir.join("crates/srx-clean/src");
        let self_src = dir.join("crates/srx-xtask/src");
        fs::create_dir_all(&clean_src)?;
        fs::create_dir_all(&self_src)?;
        fs::write(dir.join("Cargo.toml"), "[workspace]\nmembers = []\n")?;
        fs::write(
            dir.join("crates/srx-clean/Cargo.toml"),
            "[package]\nname = \"srx-clean\"\n",
        )?;
        fs::write(clean_src.join("lib.rs"), "pub fn ok() -> bool { true }\n")?;
        fs::write(
            self_src.join("validate.rs"),
            "const X: &str = \"sharbh-enterprise check_entitlement MeterUsage\";\n",
        )?;

        let mut errs = Vec::new();
        check_zero_entitlement_boundary(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        #[cfg(unix)]
        {
            let outside = dir.join("outside_crate");
            fs::create_dir_all(&outside)?;
            fs::write(
                outside.join("Cargo.toml"),
                "[dependencies]\nsharbh-enterprise = \"0.1\"\n",
            )?;
            let linked_crate = dir.join("crates/srx-linked");
            std::os::unix::fs::symlink(&outside, &linked_crate)?;
            let mut link_errs = Vec::new();
            check_zero_entitlement_boundary(&dir, &mut link_errs);
            assert!(
                link_errs
                    .iter()
                    .any(|e| e.contains("Symlinked crate entry")),
                "expected fail-closed error for symlinked crate dir: {link_errs:?}"
            );
            let mut hygiene_errs = Vec::new();
            super::check_workspace_hygiene(&dir, &mut hygiene_errs);
            assert!(
                hygiene_errs
                    .iter()
                    .any(|e| e.contains("Symlinked crate entry")),
                "expected hygiene fail-closed error for symlinked crate dir: {hygiene_errs:?}"
            );
            fs::remove_file(&linked_crate)?;

            let sym_manifest_dir = dir.join("crates/srx-symmanifest");
            fs::create_dir_all(&sym_manifest_dir)?;
            std::os::unix::fs::symlink(
                outside.join("Cargo.toml"),
                sym_manifest_dir.join("Cargo.toml"),
            )?;
            let mut manifest_errs = Vec::new();
            check_zero_entitlement_boundary(&dir, &mut manifest_errs);
            assert!(
                manifest_errs
                    .iter()
                    .any(|e| e.contains("Symlinked manifest")),
                "expected fail-closed error for symlinked Cargo.toml: {manifest_errs:?}"
            );
            let mut hygiene_manifest_errs = Vec::new();
            super::check_workspace_hygiene(&dir, &mut hygiene_manifest_errs);
            assert!(
                hygiene_manifest_errs
                    .iter()
                    .any(|e| e.contains("Symlinked manifest")),
                "expected hygiene fail-closed error for symlinked Cargo.toml: {hygiene_manifest_errs:?}"
            );
            fs::remove_dir_all(&sym_manifest_dir)?;
        }

        let foo_src = dir.join("crates/srx-foo/src");
        fs::create_dir_all(&foo_src)?;
        fs::write(
            dir.join("crates/srx-foo/Cargo.toml"),
            "[dependencies]\nsharbh-enterprise = \"0.1\"\n",
        )?;
        fs::write(
            foo_src.join("lib.rs"),
            "pub fn check_entitlement() {}\npub struct MeterUsage;\n",
        )?;

        let mut errs = Vec::new();
        check_zero_entitlement_boundary(&dir, &mut errs);
        assert_eq!(errs.len(), 3, "expected 3 errors, got: {errs:?}");

        // Clean submodule self-validators are not flagged, while hub leaks are caught.
        let sn_gates = dir.join("shulni/crates/sn-xtask/src");
        let pn_gates = dir.join("prangri/crates/pn-xtask/src");
        fs::create_dir_all(&sn_gates)?;
        fs::create_dir_all(&pn_gates)?;
        fs::write(
            sn_gates.join("gates.rs"),
            "const X: &str = \"sharbh-enterprise MeterUsage\";\n",
        )?;
        fs::write(
            pn_gates.join("gates.rs"),
            "const X: &str = \"sharbh-enterprise LicenseEnforcer\";\n",
        )?;
        let hub_src = dir.join("hub/crates/srx-hub/src");
        fs::create_dir_all(&hub_src)?;
        fs::write(
            dir.join("hub/Cargo.toml"),
            "[dependencies]\nsharbh-enterprise = \"0.1\"\n",
        )?;
        fs::write(hub_src.join("lib.rs"), "pub struct RegisterUsage;\n")?;
        let gateway_src = dir.join("gateway/src");
        fs::create_dir_all(&gateway_src)?;
        fs::write(gateway_src.join("lib.rs"), "pub struct MeterUsage;\n")?;

        let mut errs = Vec::new();
        check_zero_entitlement_boundary(&dir, &mut errs);
        assert_eq!(errs.len(), 6, "expected 6 errors, got: {errs:?}");

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

const FORBIDDEN_GITHUB_EXTS: &[&str] = &[
    ".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".ps1", ".rb", ".pl", ".php",
];

const FORBIDDEN_WORKFLOW_INTERPS: &[&str] = &["python", "python3", "node", "ruby", "perl", "php"];

fn check_github_script_policy(repo_root: &Path, errors: &mut Vec<String>) {
    let gh_dir = repo_root.join(".github");
    if !gh_dir.is_dir() {
        return;
    }
    let mut forbidden_files = Vec::new();
    let mut workflow_files = Vec::new();
    walk_github_files(
        repo_root,
        &gh_dir,
        0,
        &mut forbidden_files,
        &mut workflow_files,
        errors,
    );
    forbidden_files.sort();
    for rel in forbidden_files {
        errors.push(format!(
            "Forbidden script file '{rel}' under .github/. Use pure Rust in crates/srx-xtask or crates/srx-flow."
        ));
    }
    workflow_files.sort();
    for rel in workflow_files {
        let abs = repo_root.join(&rel);
        let Ok(content) = fs::read_to_string(&abs) else {
            errors.push(format!("Cannot read workflow '{rel}'."));
            continue;
        };
        check_workflow_yaml(&rel, &content, errors);
    }
}

fn walk_github_files(
    repo_root: &Path,
    dir: &Path,
    depth: usize,
    forbidden_files: &mut Vec<String>,
    workflow_files: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    if depth > MAX_WALK_DEPTH {
        errors.push(format!(
            "Directory nesting exceeded {MAX_WALK_DEPTH} under {}",
            dir.display()
        ));
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        errors.push(format!("Cannot read {}", dir.display()));
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            walk_github_files(
                repo_root,
                &path,
                depth + 1,
                forbidden_files,
                workflow_files,
                errors,
            );
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let lower = rel.to_ascii_lowercase();
        if FORBIDDEN_GITHUB_EXTS.iter().any(|ext| lower.ends_with(ext)) {
            forbidden_files.push(rel);
        } else if lower.starts_with(".github/workflows/")
            && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
        {
            workflow_files.push(rel);
        }
    }
}

fn find_forbidden_interp(command_line: &str) -> Option<&'static str> {
    let trimmed = command_line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    for segment in trimmed.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ';' | '|' | '&' | '(' | ')' | '`' | '\'' | '"' | '=' | ','
            )
    }) {
        if segment.is_empty() {
            continue;
        }
        let base = segment.rsplit('/').next().unwrap_or(segment);
        if let Some(&interp) = FORBIDDEN_WORKFLOW_INTERPS.iter().find(|&&i| i == base) {
            return Some(interp);
        }
    }
    None
}

fn is_block_scalar_indicator(rhs: &str) -> bool {
    matches!(rhs, "|" | ">" | "|-" | ">-" | "|+" | ">+")
}

fn check_workflow_yaml(rel: &str, content: &str, errors: &mut Vec<String>) {
    let mut run_block_indent: Option<usize> = None;
    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        let indent = raw.bytes().take_while(|b| *b == b' ').count();
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(block_indent) = run_block_indent {
            if indent > block_indent {
                let is_pitch_uv_bootstrap = rel == ".github/workflows/pitch-release.yml"
                    && trimmed == "python3 -m pip install --user uv";
                if !is_pitch_uv_bootstrap && let Some(interp) = find_forbidden_interp(trimmed) {
                    errors.push(format!(
                        "Forbidden workflow interpreter '{interp}' in '{rel}:{line_no}' run block."
                    ));
                }
                continue;
            }
            run_block_indent = None;
        }
        let active = strip_toml_comment(raw);
        let active_trimmed = active.trim();
        if let Some(after_uses) = active_trimmed
            .strip_prefix("uses:")
            .or_else(|| active_trimmed.strip_prefix("- uses:"))
            && after_uses.contains("actions/github-script")
        {
            errors.push(format!(
                "Forbidden action 'actions/github-script' in '{rel}:{line_no}'."
            ));
            continue;
        }
        if let Some(after_run) = active_trimmed
            .strip_prefix("run:")
            .or_else(|| active_trimmed.strip_prefix("- run:"))
        {
            let rhs = after_run.trim();
            if is_block_scalar_indicator(rhs) {
                run_block_indent = Some(indent);
            } else if let Some(interp) = find_forbidden_interp(rhs) {
                errors.push(format!(
                    "Forbidden workflow interpreter '{interp}' in '{rel}:{line_no}' run step."
                ));
            }
        }
    }
}

#[cfg(test)]
mod github_script_policy_tests {
    use super::check_github_script_policy;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn enforces_github_script_policy_without_false_positives()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-gh-policy-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        let wf_dir = dir.join(".github/workflows");
        fs::create_dir_all(&wf_dir)?;

        fs::write(
            wf_dir.join("clean.yml"),
            "name: clean\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          python-version: \"3.12\"\n          node-version: \"22\"\n      - run: cargo test --workspace\n      - run: |\n          echo node_modules\n          # python3 comment ignored\n          cargo check\n",
        )?;
        fs::write(
            wf_dir.join("pitch-release.yml"),
            "jobs:\n  j:\n    steps:\n      - run: |\n          python3 -m pip install --user uv\n",
        )?;
        let mut errs = Vec::new();
        check_github_script_policy(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        fs::write(
            wf_dir.join("pitch-release.yml"),
            "jobs:\n  j:\n    steps:\n      - run: |\n          python3 -c \"print(1)\"\n",
        )?;
        let mut pitch_errs = Vec::new();
        check_github_script_policy(&dir, &mut pitch_errs);
        assert!(
            pitch_errs
                .iter()
                .any(|e| e.contains("pitch-release.yml") && e.contains("python3")),
            "expected pitch-release.yml ad-hoc python3 to fail: {pitch_errs:?}"
        );
        fs::remove_file(wf_dir.join("pitch-release.yml"))?;

        fs::create_dir_all(dir.join(".github/scripts"))?;
        fs::write(dir.join(".github/helper.py"), "print(1)\n")?;
        fs::write(dir.join(".github/scripts/run.sh"), "echo hi\n")?;
        fs::write(
            wf_dir.join("bad-action.yml"),
            "jobs:\n  j:\n    steps:\n      - uses: actions/github-script@v7\n",
        )?;
        fs::write(
            wf_dir.join("bad-run.yml"),
            "jobs:\n  j:\n    steps:\n      - run: python3 -c \"print(1)\"\n      - run: |\n          echo ok\n          node index.js\n",
        )?;
        let mut errs = Vec::new();
        check_github_script_policy(&dir, &mut errs);
        assert!(errs.iter().any(|e| e.contains(".github/helper.py")));
        assert!(errs.iter().any(|e| e.contains(".github/scripts/run.sh")));
        assert!(errs.iter().any(|e| e.contains("actions/github-script")));
        assert!(errs.iter().any(|e| e.contains("python3")));
        assert!(errs.iter().any(|e| e.contains("'node'")));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
