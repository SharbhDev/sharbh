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
    check_journey_svgs(repo_root, &mut errors);
    check_shop_catalog(repo_root, &mut errors);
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
        "OK: pure-Rust layout, TOML configs, workspace hygiene, clean-room assets, WiX manifest, brand SVGs, shop catalog, hooks, and zero-entitlement boundary validated."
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

const MAX_SVG_FILE_BYTES: u64 = 4 * 1024 * 1024;

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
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
    if let Ok(meta) = fs::symlink_metadata(&root_manifest) {
        if meta.file_type().is_symlink() {
            errors.push("Symlinked root Cargo.toml is forbidden.".to_owned());
        } else if meta.file_type().is_file()
            && let Ok(content) = fs::read_to_string(&root_manifest)
        {
            let active: String = content
                .lines()
                .map(strip_toml_comment)
                .collect::<Vec<_>>()
                .join("\n");
            if active.contains("[workspace]") {
                for required in [
                    "edition = \"2024\"",
                    "rust-version = \"1.92.0\"",
                    "license = \"Apache-2.0\"",
                    "unsafe_code = \"forbid\"",
                ] {
                    if !active.contains(required) {
                        errors.push(format!(
                            "Root Cargo.toml must declare `{required}` (P-01/P-11)."
                        ));
                    }
                }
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
        "srx-web",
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
            if crate_name == "srx-web" && dir.join("src").is_dir() {
                check_srx_web_unsafe_boundary(&dir, errors);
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

fn check_srx_web_unsafe_boundary(crate_dir: &Path, errors: &mut Vec<String>) {
    let lib_rs = crate_dir.join("src/lib.rs");
    match fs::symlink_metadata(&lib_rs) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            errors.push("crates/srx-web/src/lib.rs must be a regular non-symlink file.".to_owned());
            return;
        }
        Ok(_) => {
            let Ok(text) = fs::read_to_string(&lib_rs) else {
                errors.push("Cannot read crates/srx-web/src/lib.rs.".to_owned());
                return;
            };
            const REQUIRED_NATIVE_FORBID: &str =
                "#![cfg_attr(not(target_arch = \"wasm32\"), forbid(unsafe_code))]";
            if !text.contains(REQUIRED_NATIVE_FORBID) {
                errors.push(format!(
                    "crates/srx-web/src/lib.rs must declare `{REQUIRED_NATIVE_FORBID}`."
                ));
            }
        }
        Err(_) => {
            errors.push("Missing crates/srx-web/src/lib.rs.".to_owned());
            return;
        }
    }
    let src_dir = crate_dir.join("src");
    walk_srx_web_rs(&src_dir, &src_dir, 0, errors);
}

fn walk_srx_web_rs(src_root: &Path, dir: &Path, depth: usize, errors: &mut Vec<String>) {
    if depth > MAX_WALK_DEPTH {
        errors.push(format!(
            "Directory recursion limit exceeded under crates/srx-web/src at {}.",
            dir.display()
        ));
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        errors.push(format!("Cannot read {}.", dir.display()));
        return;
    };
    let mut paths = Vec::new();
    for entry in entries.flatten() {
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        let rel = path
            .strip_prefix(src_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(meta) = fs::symlink_metadata(&path) else {
            errors.push(format!("Cannot inspect crates/srx-web/src/{rel}."));
            continue;
        };
        if meta.file_type().is_symlink() {
            errors.push(format!(
                "Symlinked entry 'crates/srx-web/src/{rel}' is forbidden."
            ));
            continue;
        }
        if meta.is_dir() {
            walk_srx_web_rs(src_root, &path, depth + 1, errors);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            errors.push(format!("Cannot read crates/srx-web/src/{rel}."));
            continue;
        };
        let is_wasm_abi = rel == "wasm_abi.rs";
        let stripped = strip_rust_comments_and_strings(&text);
        for (idx, (code_line, raw_line)) in stripped.lines().zip(text.lines()).enumerate() {
            let line_no = idx + 1;
            check_srx_web_line(&rel, line_no, is_wasm_abi, code_line, raw_line, errors);
        }
    }
}

fn check_srx_web_line(
    rel: &str,
    line_no: usize,
    is_wasm_abi: bool,
    code_line: &str,
    raw_line: &str,
    errors: &mut Vec<String>,
) {
    let bytes = code_line.as_bytes();
    let mut i = 0usize;
    while let Some(offset) = code_line[i..].find("unsafe") {
        let start = i + offset;
        let end = start + "unsafe".len();
        let prev_ident = start > 0 && is_rust_ident_byte(bytes[start - 1]);
        let next_ident = end < bytes.len() && is_rust_ident_byte(bytes[end]);
        i = end;
        if prev_ident || next_ident {
            continue;
        }
        if end < bytes.len() && code_line[end..].starts_with("_code") {
            continue;
        }
        let rest_compact: String = code_line[end..]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if is_wasm_abi && rest_compact.starts_with("(no_mangle)") {
            continue;
        }
        errors.push(format!(
            "Forbidden `unsafe` token in crates/srx-web/src/{rel}:{line_no} (only `unsafe(no_mangle)` in wasm_abi.rs is allowed)."
        ));
    }

    let code_compact: String = code_line
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if code_compact.contains("allow(unsafe_code)") {
        let raw_compact: String = raw_line
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let allowed_wasm_attr = is_wasm_abi
            && raw_compact.contains("cfg_attr(target_arch=\"wasm32\",allow(unsafe_code))");
        if !allowed_wasm_attr {
            errors.push(format!(
                "Forbidden `allow(unsafe_code)` in crates/srx-web/src/{rel}:{line_no} (only `cfg_attr(target_arch = \"wasm32\", allow(unsafe_code))` in wasm_abi.rs is allowed)."
            ));
        }
    }
}

fn is_rust_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn strip_rust_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if block_depth > 0 {
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_depth += 1;
                out.push_str("  ");
                i += 2;
            } else if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                block_depth -= 1;
                out.push_str("  ");
                i += 2;
            } else if b == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        // Line comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            block_depth = 1;
            out.push_str("  ");
            i += 2;
            continue;
        }
        // Raw string: r"...", r#"..."#, br#"..."#
        let raw_start = if b == b'r' {
            Some(i + 1)
        } else if b == b'b' && bytes.get(i + 1) == Some(&b'r') {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start
            && (i == 0 || !is_rust_ident_byte(bytes[i - 1]))
        {
            let mut hashes = 0usize;
            while bytes.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                let start_i = i;
                i = j + 1;
                for _ in start_i..i {
                    out.push(' ');
                }
                while i < bytes.len() {
                    if bytes[i] == b'"'
                        && i + hashes < bytes.len()
                        && bytes[i + 1..=i + hashes].iter().all(|&h| h == b'#')
                    {
                        for _ in 0..=hashes {
                            out.push(' ');
                        }
                        i += 1 + hashes;
                        break;
                    }
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    } else {
                        out.push(' ');
                    }
                    i += 1;
                }
                continue;
            }
        }
        // Regular string literal (or b"...")
        if b == b'"' {
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                let sb = bytes[i];
                if sb == b'\\' {
                    out.push(' ');
                    if let Some(&next) = bytes.get(i + 1) {
                        out.push(if next == b'\n' { '\n' } else { ' ' });
                        i += 2;
                    } else {
                        i += 1;
                    }
                } else if sb == b'"' {
                    out.push(' ');
                    i += 1;
                    break;
                } else {
                    out.push(if sb == b'\n' { '\n' } else { ' ' });
                    i += 1;
                }
            }
            continue;
        }
        // Char literal (avoid confusing lifetimes like 'a)
        if b == b'\'' {
            if bytes.get(i + 1) == Some(&b'\\') {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' && j - i <= 12 {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'\'') {
                    for _ in i..=j {
                        out.push(' ');
                    }
                    i = j + 1;
                    continue;
                }
            } else if bytes.get(i + 2) == Some(&b'\'') {
                out.push_str("   ");
                i += 3;
                continue;
            }
        }
        let Some(ch) = src[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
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

const MAX_SHOP_CATALOG_BYTES: u64 = 64 * 1024;

fn check_brand_svgs(repo_root: &Path, errors: &mut Vec<String>) {
    check_svg_dir(repo_root, "brand/assets", true, errors);
    check_svg_dir(repo_root, "brand/print", false, errors);
    check_svg_dir(repo_root, "pitch/assets", false, errors);
}

fn check_journey_svgs(repo_root: &Path, errors: &mut Vec<String>) {
    let rel_dir = "journeys/generated/svg";
    if !repo_root.join(rel_dir).is_dir() {
        return;
    }
    check_svg_dir(repo_root, rel_dir, true, errors);
}

fn has_forbidden_svg_tag(lower: &str, tag: &str) -> bool {
    let needle = format!("<{tag}");
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while let Some(off) = lower[i..].find(&needle) {
        let end = i + off + needle.len();
        if bytes
            .get(end)
            .is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'>'))
        {
            return true;
        }
        i = end;
    }
    false
}

fn check_svg_dir(repo_root: &Path, rel_dir: &str, require_dir: bool, errors: &mut Vec<String>) {
    let dir = repo_root.join(rel_dir);
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            errors.push(format!("Symlinked SVG directory '{rel_dir}' is forbidden."));
            return;
        }
        Ok(meta) if meta.file_type().is_dir() => {}
        _ => {
            if require_dir {
                errors.push(format!("Missing {rel_dir} directory."));
            }
            return;
        }
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        errors.push(format!("Cannot read {rel_dir} directory."));
        return;
    };
    let mut svgs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("svg") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown.svg")
            .to_owned();
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                errors.push(format!("Symlinked SVG is forbidden in {rel_dir}/{name}."));
            }
            Ok(meta) if meta.is_file() => {
                if meta.len() > MAX_SVG_FILE_BYTES {
                    errors.push(format!(
                        "SVG file {rel_dir}/{name} exceeds {MAX_SVG_FILE_BYTES} byte cap."
                    ));
                } else {
                    svgs.push((name, path));
                }
            }
            _ => {
                errors.push(format!("Cannot inspect {rel_dir}/{name}."));
            }
        }
    }
    svgs.sort_by(|a, b| a.0.cmp(&b.0));
    if require_dir && svgs.is_empty() {
        errors.push(format!("No SVG files found in {rel_dir}."));
        return;
    }
    for (name, path) in svgs {
        let Ok(content) = fs::read_to_string(&path) else {
            errors.push(format!("Cannot read {rel_dir}/{name}."));
            continue;
        };
        let trimmed = content.trim();
        let has_open = trimmed.starts_with("<svg")
            || (trimmed.starts_with("<?xml") && trimmed.contains("<svg"));
        let has_close = trimmed.ends_with("</svg>");
        if !has_open || !has_close {
            errors.push(format!(
                "Invalid SVG wrapper in {rel_dir}/{name} (expected <svg ...>...</svg>)."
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
            "data:",
            "https://",
            "<?xml-stylesheet",
        ] {
            if lower.contains(forbidden) {
                errors.push(format!(
                    "Forbidden SVG construct '{forbidden}' in {rel_dir}/{name}."
                ));
            }
        }
        let cleaned_http = lower
            .replace("http://www.w3.org/2000/svg", "")
            .replace("http://www.w3.org/1999/xlink", "");
        if cleaned_http.contains("http://") {
            errors.push(format!(
                "Forbidden external http:// URL in {rel_dir}/{name}."
            ));
        }
        for tag in ["iframe", "object", "embed", "animate", "set"] {
            if has_forbidden_svg_tag(&lower, tag) {
                errors.push(format!(
                    "Forbidden SVG element '<{tag}>' in {rel_dir}/{name}."
                ));
            }
        }
        for proto_rel in [
            "href=\"//",
            "href='//",
            "url(//",
            "url(\"//",
            "url('//",
            "srcdoc",
        ] {
            if lower.contains(proto_rel) {
                errors.push(format!(
                    "Forbidden SVG construct '{proto_rel}' in {rel_dir}/{name}."
                ));
            }
        }
        if has_inline_svg_event_handler(&lower) {
            errors.push(format!(
                "Forbidden inline SVG event handler in {rel_dir}/{name}."
            ));
        }
    }
}

fn unquote_yaml_scalar(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn contains_forbidden_shop_prefix(title: &str) -> Option<&'static str> {
    const FORBIDDEN: &[&str] = &["srx", "srxd", "sn", "pn", "prx", "pg"];
    for token in title.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.is_empty() {
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if let Some(&hit) = FORBIDDEN.iter().find(|&&p| lower == p) {
            return Some(hit);
        }
    }
    None
}

#[derive(Default)]
struct ShopSku {
    id: String,
    pillar: String,
    title: String,
    register: String,
    master_svg: String,
}

fn validate_shop_sku(
    repo_root: &Path,
    sku: &ShopSku,
    seen_ids: &mut std::collections::BTreeSet<String>,
    pillar_statuses: &std::collections::BTreeMap<String, String>,
    errors: &mut Vec<String>,
) {
    if sku.id.is_empty() {
        errors.push("brand/shop/catalog.yaml SKU is missing non-empty id.".to_owned());
        return;
    }
    if !seen_ids.insert(sku.id.clone()) {
        errors.push(format!(
            "brand/shop/catalog.yaml has duplicate SKU id '{}'.",
            sku.id
        ));
    }
    if sku.pillar.is_empty() {
        errors.push(format!(
            "brand/shop/catalog.yaml SKU '{}' is missing pillar.",
            sku.id
        ));
    } else if matches!(sku.pillar.as_str(), "shulni" | "prangri")
        && pillar_statuses.get(&sku.pillar).map(String::as_str) == Some("gated_m4")
    {
        errors.push(format!(
            "brand/shop/catalog.yaml SKU '{}' targets '{}' while pillar status is 'gated_m4' (ADR-0020).",
            sku.id, sku.pillar
        ));
    }
    if sku.register != "Register A" {
        errors.push(format!(
            "brand/shop/catalog.yaml SKU '{}' must use register 'Register A' (got '{}').",
            sku.id, sku.register
        ));
    }
    if let Some(prefix) = contains_forbidden_shop_prefix(&sku.title) {
        errors.push(format!(
            "brand/shop/catalog.yaml SKU '{}' title contains forbidden prefix token '{prefix}'.",
            sku.id
        ));
    }
    let svg = sku.master_svg.as_str();
    if !svg.starts_with("brand/print/")
        || !svg.ends_with(".svg")
        || svg.contains("..")
        || svg.contains('\\')
    {
        errors.push(format!(
            "brand/shop/catalog.yaml SKU '{}' master_svg '{svg}' must be a clean relative brand/print/*.svg path.",
            sku.id
        ));
    } else {
        let svg_path = repo_root.join(svg);
        match fs::symlink_metadata(&svg_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                errors.push(format!(
                    "brand/shop/catalog.yaml SKU '{}' master_svg '{svg}' must not be a symlink.",
                    sku.id
                ));
            }
            Ok(meta) if meta.is_file() => {}
            _ => {
                errors.push(format!(
                    "brand/shop/catalog.yaml SKU '{}' master_svg '{svg}' does not exist as a regular file.",
                    sku.id
                ));
            }
        }
    }
}

fn check_shop_catalog(repo_root: &Path, errors: &mut Vec<String>) {
    let shop_dir = repo_root.join("brand/shop");
    if !shop_dir.exists() {
        return;
    }
    let Ok(entries) = fs::read_dir(&shop_dir) else {
        errors.push("Cannot read brand/shop directory.".to_owned());
        return;
    };
    let mut found_catalog = false;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "catalog.yaml" {
            found_catalog = true;
        } else {
            errors.push(format!(
                "Unexpected entry 'brand/shop/{name}'; brand/shop/ may contain only catalog.yaml."
            ));
        }
    }
    if !found_catalog {
        errors.push("Missing brand/shop/catalog.yaml.".to_owned());
        return;
    }

    let catalog_path = shop_dir.join("catalog.yaml");
    let Ok(meta) = fs::symlink_metadata(&catalog_path) else {
        errors.push("Cannot inspect brand/shop/catalog.yaml.".to_owned());
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        errors.push("brand/shop/catalog.yaml must be a regular non-symlink file.".to_owned());
        return;
    }
    if meta.len() > MAX_SHOP_CATALOG_BYTES {
        errors.push(format!(
            "brand/shop/catalog.yaml exceeds size cap ({} > {MAX_SHOP_CATALOG_BYTES} bytes).",
            meta.len()
        ));
        return;
    }
    let Ok(text) = fs::read_to_string(&catalog_path) else {
        errors.push("Cannot read brand/shop/catalog.yaml as UTF-8.".to_owned());
        return;
    };

    const BANNED_KEYS: &[&str] = &[
        "price",
        "price_usd",
        "price_inr",
        "price_eur",
        "unit_price",
        "stock",
        "stock_count",
        "inventory",
        "qty",
        "quantity",
    ];
    let mut schema_version: Option<String> = None;
    let mut launch_state: Option<String> = None;
    let mut checkout_origin: Option<String> = None;
    let mut section = String::new();
    let mut active_pillar: Option<String> = None;
    let mut pillar_statuses: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut skus: Vec<ShopSku> = Vec::new();
    let mut current_sku: Option<ShopSku> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line.contains('\t') {
            errors.push(format!(
                "brand/shop/catalog.yaml:{line_no} contains forbidden tab indentation."
            ));
        }
        if raw_line.chars().any(is_bidi_control) {
            errors.push(format!(
                "brand/shop/catalog.yaml:{line_no} contains forbidden BiDi control character."
            ));
        }
        let code = strip_toml_comment(raw_line).trim_end();
        if code.trim().is_empty() {
            continue;
        }
        for currency in ['$', '₹', '€', '£'] {
            if code.contains(currency) {
                errors.push(format!(
                    "brand/shop/catalog.yaml:{line_no} contains forbidden currency symbol '{currency}'."
                ));
            }
        }
        let indent = code.len() - code.trim_start_matches(' ').len();
        let trimmed = code.trim();
        let kv_line = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        if let Some((raw_key, raw_val)) = kv_line.split_once(':') {
            let key = raw_key.trim();
            if BANNED_KEYS.contains(&key) {
                errors.push(format!(
                    "brand/shop/catalog.yaml:{line_no} contains forbidden live commerce key '{key}'."
                ));
            }
            let val = unquote_yaml_scalar(raw_val).to_owned();
            if indent == 0 {
                if let Some(sku) = current_sku.take() {
                    skus.push(sku);
                }
                section = key.to_owned();
                active_pillar = None;
                match key {
                    "schema_version" => schema_version = Some(val),
                    "launch_state" => launch_state = Some(val),
                    "checkout_origin" => checkout_origin = Some(val),
                    _ => {}
                }
            } else if section == "pillars" {
                if indent == 2 {
                    active_pillar = Some(key.to_owned());
                } else if indent == 4
                    && key == "status"
                    && let Some(pillar) = active_pillar.as_ref()
                {
                    pillar_statuses.insert(pillar.clone(), val);
                }
            } else if section == "skus" {
                if indent == 2 && trimmed.starts_with("- ") && key == "id" {
                    if let Some(sku) = current_sku.take() {
                        skus.push(sku);
                    }
                    current_sku = Some(ShopSku {
                        id: val,
                        ..ShopSku::default()
                    });
                } else if indent == 4
                    && let Some(sku) = current_sku.as_mut()
                {
                    match key {
                        "id" => sku.id = val,
                        "pillar" => sku.pillar = val,
                        "title" => sku.title = val,
                        "register" => sku.register = val,
                        "master_svg" => sku.master_svg = val,
                        _ => {}
                    }
                }
            }
        }
    }
    if let Some(sku) = current_sku.take() {
        skus.push(sku);
    }

    if schema_version.as_deref() != Some("1") {
        errors.push(format!(
            "brand/shop/catalog.yaml must set schema_version: 1 (got {:?}).",
            schema_version
        ));
    }
    if checkout_origin.as_deref() != Some("https://sharbh.shop") {
        errors.push(format!(
            "brand/shop/catalog.yaml checkout_origin must be 'https://sharbh.shop' (got {:?}).",
            checkout_origin
        ));
    }
    let version = fs::read_to_string(repo_root.join("VERSION"))
        .ok()
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    if version.starts_with("0.0.") && launch_state.as_deref() != Some("staged") {
        errors.push(format!(
            "brand/shop/catalog.yaml must keep launch_state: staged during VERSION {version} (got {:?}).",
            launch_state
        ));
    }
    if skus.is_empty() {
        errors.push("brand/shop/catalog.yaml must declare at least one SKU.".to_owned());
    }
    let mut seen_ids = std::collections::BTreeSet::new();
    for sku in &skus {
        validate_shop_sku(repo_root, sku, &mut seen_ids, &pillar_statuses, errors);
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

fn parse_gitmodules_section_name(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let inner = trimmed.strip_prefix('[')?.strip_suffix(']')?.trim();
    let rest = inner.strip_prefix("submodule")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let quoted = rest.trim();
    let name = quoted.strip_prefix('"')?.strip_suffix('"')?;
    Some(name.to_owned())
}

pub fn check_gitmodules_allowlist(repo_root: &Path, errors: &mut Vec<String>) {
    let path = repo_root.join(".gitmodules");
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            errors.push("Symlinked .gitmodules is forbidden.".to_owned());
            return;
        }
        Ok(meta) if meta.file_type().is_file() => {}
        _ => return,
    }
    let Ok(content) = fs::read_to_string(&path) else {
        errors.push("Cannot read .gitmodules.".to_owned());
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
        let line = strip_toml_comment(raw).trim();
        let line = line.split(';').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = parse_gitmodules_section_name(line) {
            flush(
                &mut current_name,
                &mut current_path,
                &mut current_url,
                &mut found,
            );
            current_name = Some(name);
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
    let mut seen_names = std::collections::BTreeSet::new();
    for (name, spath, url) in &found {
        if !seen_names.insert(name.as_str()) {
            errors.push(format!("Duplicate submodule '{name}' in .gitmodules."));
            continue;
        }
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
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            errors.push(format!(
                "Symlinked entry '{rel}' under .github/ is forbidden."
            ));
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
        let base = segment
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(segment)
            .to_ascii_lowercase();
        let normalized = base.strip_suffix(".exe").unwrap_or(&base);
        if let Some(&interp) = FORBIDDEN_WORKFLOW_INTERPS
            .iter()
            .find(|&&i| i == normalized)
        {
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
            && after_uses
                .to_ascii_lowercase()
                .contains("actions/github-script")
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

#[cfg(test)]
mod shop_catalog_tests {
    use super::{check_brand_svgs, check_journey_svgs, check_shop_catalog};
    use std::fs;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn live_shop_catalog_and_print_svgs_validate_cleanly() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut errors = Vec::new();
        check_brand_svgs(&root, &mut errors);
        check_shop_catalog(&root, &mut errors);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn shop_catalog_and_print_svg_guards_reject_policy_violations()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-shop-val-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(dir.join("brand/assets"))?;
        fs::create_dir_all(dir.join("brand/print"))?;
        fs::create_dir_all(dir.join("brand/shop"))?;
        fs::write(dir.join("VERSION"), "0.0.1\n")?;
        fs::write(
            dir.join("brand/assets/mark.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>\n",
        )?;
        fs::write(
            dir.join("brand/print/mark-dark.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>\n",
        )?;
        fs::write(
            dir.join("brand/print/bad.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>\n",
        )?;
        fs::write(dir.join("brand/shop/sample.png"), b"not-allowed")?;
        fs::write(
            dir.join("brand/shop/catalog.yaml"),
            r#"schema_version: 1
launch_state: live
checkout_origin: "https://shop.sharbh.dev"
pillars:
  sharbh:
    status: "active_after_0c"
  shulni:
    status: "gated_m4"
skus:
  - id: "bad-missing"
    pillar: "shulni"
    title: "SRX Sticker"
    register: "Register A"
    master_svg: "brand/print/missing.svg"
    price_usd: 29
    stock: 10
  - id: "bad-escape"
    pillar: "sharbh"
    title: "Clean Tee"
    register: "Register A"
    master_svg: "../brand/assets/mark.svg"
"#,
        )?;

        let mut errors = Vec::new();
        check_brand_svgs(&dir, &mut errors);
        check_shop_catalog(&dir, &mut errors);

        for needle in [
            "brand/print/bad.svg",
            "brand/shop/sample.png",
            "launch_state: staged",
            "checkout_origin",
            "price_usd",
            "stock",
            "gated_m4",
            "forbidden prefix token 'srx'",
            "brand/print/missing.svg",
            "../brand/assets/mark.svg",
        ] {
            assert!(
                errors.iter().any(|e| e.contains(needle)),
                "expected error containing '{needle}', got: {errors:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn pitch_svg_guards_reject_malicious_and_symlinked_light_slides()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-pitch-svg-val-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(dir.join("brand/assets"))?;
        fs::create_dir_all(dir.join("pitch/assets"))?;
        fs::write(
            dir.join("brand/assets/mark.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>\n",
        )?;
        fs::write(
            dir.join("pitch/assets/slide-01.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>\n",
        )?;
        fs::write(
            dir.join("pitch/assets/slide-01-light.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\" onmouseover=\"alert(1)\"></svg>\n",
        )?;
        fs::write(
            dir.join("pitch/assets/slide-02-light.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><!-- --><!DOCTYPE svg></svg>\n",
        )?;
        #[cfg(unix)]
        std::os::unix::fs::symlink("slide-01.svg", dir.join("pitch/assets/slide-03-light.svg"))?;

        let mut errors = Vec::new();
        check_brand_svgs(&dir, &mut errors);

        assert!(
            errors.iter().any(|e| {
                e.contains("pitch/assets/slide-01-light.svg")
                    && e.contains("inline SVG event handler")
            }),
            "expected inline event handler error for slide-01-light.svg, got: {errors:?}"
        );
        assert!(
            errors.iter().any(|e| {
                e.contains("pitch/assets/slide-02-light.svg") && e.contains("<!doctype")
            }),
            "expected <!doctype error for slide-02-light.svg, got: {errors:?}"
        );
        #[cfg(unix)]
        assert!(
            errors.iter().any(|e| {
                e.contains("pitch/assets/slide-03-light.svg") && e.contains("Symlinked SVG")
            }),
            "expected symlink error for slide-03-light.svg, got: {errors:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn svg_dir_guards_reject_external_urls_data_uris_and_journey_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-svg-unified-val-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(dir.join("brand/assets"))?;
        fs::create_dir_all(dir.join("journeys/generated/svg"))?;
        fs::write(
            dir.join("brand/assets/mark.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:xlink=\"http://www.w3.org/1999/xlink\"></svg>\n",
        )?;
        fs::write(
            dir.join("journeys/generated/svg/cli.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>\n",
        )?;
        fs::write(
            dir.join("brand/assets/ext-https.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"https://example.com/x.png\"/></svg>\n",
        )?;
        fs::write(
            dir.join("brand/assets/ext-http.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"http://example.com/x.png\"/></svg>\n",
        )?;
        fs::write(
            dir.join("brand/assets/data-uri.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"data:image/svg+xml;base64,AA==\"/></svg>\n",
        )?;
        #[cfg(unix)]
        std::os::unix::fs::symlink("cli.svg", dir.join("journeys/generated/svg/sym.svg"))?;

        let mut errors = Vec::new();
        check_brand_svgs(&dir, &mut errors);
        check_journey_svgs(&dir, &mut errors);

        for (file, token) in [
            ("brand/assets/ext-https.svg", "https://"),
            ("brand/assets/ext-http.svg", "http://"),
            ("brand/assets/data-uri.svg", "data:"),
        ] {
            assert!(
                errors.iter().any(|e| e.contains(file) && e.contains(token)),
                "expected error for {file} containing '{token}', got: {errors:?}"
            );
        }
        #[cfg(unix)]
        assert!(
            errors.iter().any(|e| {
                e.contains("journeys/generated/svg/sym.svg") && e.contains("Symlinked SVG")
            }),
            "expected symlink error for journeys/generated/svg/sym.svg, got: {errors:?}"
        );
        assert!(
            !errors.iter().any(|e| e.contains("brand/assets/mark.svg")),
            "valid SVG namespaces should not fail: {errors:?}"
        );
        assert!(
            !errors
                .iter()
                .any(|e| e.contains("journeys/generated/svg/cli.svg")),
            "valid journey SVG should not fail: {errors:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

#[cfg(test)]
mod srx_web_unsafe_boundary_tests {
    use super::{check_srx_web_unsafe_boundary, check_workspace_hygiene};
    use std::fs;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn live_workspace_hygiene_accepts_srx_web_wasm_abi_boundary() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut errors = Vec::new();
        check_workspace_hygiene(&root, &mut errors);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn srx_web_unsafe_boundary_rejects_native_weakening_and_unsafe_blocks()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-web-unsafe-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(dir.join("src"))?;
        fs::write(
            dir.join("src/lib.rs"),
            "pub mod wasm_abi;\npub mod server;\n",
        )?;
        fs::write(
            dir.join("src/wasm_abi.rs"),
            "#[cfg_attr(target_arch = \"wasm32\", allow(unsafe_code))]\n\
#[cfg_attr(target_arch = \"wasm32\", unsafe(no_mangle))]\n\
pub extern \"C\" fn ok_fn() {}\n\
pub fn bad() { unsafe { let _ = 1; } }\n",
        )?;
        fs::write(
            dir.join("src/server.rs"),
            "#[allow(unsafe_code)]\npub fn bad_server() {}\n",
        )?;

        let mut errors = Vec::new();
        check_srx_web_unsafe_boundary(&dir, &mut errors);

        for needle in [
            "crates/srx-web/src/lib.rs",
            "crates/srx-web/src/wasm_abi.rs:4",
            "crates/srx-web/src/server.rs:1",
        ] {
            assert!(
                errors.iter().any(|e| e.contains(needle)),
                "expected error containing '{needle}', got: {errors:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

#[cfg(test)]
mod validate_hardening_tests {
    use super::{
        check_brand_svgs, check_github_script_policy, check_gitmodules_allowlist,
        check_workspace_hygiene,
    };
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn hardening_blocks_commented_root_lints_svg_smil_tab_gitmodules_and_win_interps()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-val-hard-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(dir.join("brand/assets"))?;
        fs::create_dir_all(dir.join(".github/workflows"))?;

        // Commented-out unsafe_code = "forbid" in root Cargo.toml must fail.
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nedition = \"2024\"\nrust-version = \"1.92.0\"\nlicense = \"Apache-2.0\"\n# unsafe_code = \"forbid\"\n",
        )?;
        let mut h_errs = Vec::new();
        check_workspace_hygiene(&dir, &mut h_errs);
        assert!(
            h_errs.iter().any(|e| e.contains("unsafe_code")),
            "expected root Cargo.toml comment bypass to fail: {h_errs:?}"
        );

        // Protocol-relative URL and SMIL <animate> must fail in SVGs.
        fs::write(
            dir.join("brand/assets/proto-rel.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"//evil.example/a.png\"/></svg>\n",
        )?;
        fs::write(
            dir.join("brand/assets/smil.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><animate attributeName=\"href\"/></svg>\n",
        )?;
        let mut svg_errs = Vec::new();
        check_brand_svgs(&dir, &mut svg_errs);
        assert!(svg_errs.iter().any(|e| e.contains("proto-rel.svg")));
        assert!(
            svg_errs
                .iter()
                .any(|e| e.contains("smil.svg") && e.contains("<animate>"))
        );

        // Tab-spaced submodule header and duplicate submodule must fail.
        fs::write(
            dir.join(".gitmodules"),
            "[submodule\t\"evil\"]\n  path = evil\n  url = https://evil.example/repo.git\n",
        )?;
        let mut gm_errs = Vec::new();
        check_gitmodules_allowlist(&dir, &mut gm_errs);
        assert!(
            gm_errs
                .iter()
                .any(|e| e.contains("Disallowed submodule 'evil'")),
            "expected tab-spaced submodule to fail: {gm_errs:?}"
        );

        // Case-insensitive actions/github-script and Windows .exe interpreter paths must fail.
        fs::write(
            dir.join(".github/workflows/ci.yml"),
            "jobs:\n  j:\n    steps:\n      - uses: Actions/GitHub-Script@v7\n      - run: C:\\Python312\\python3.exe -c \"print(1)\"\n",
        )?;
        let mut gh_errs = Vec::new();
        check_github_script_policy(&dir, &mut gh_errs);
        assert!(gh_errs.iter().any(|e| e.contains("actions/github-script")));
        assert!(gh_errs.iter().any(|e| e.contains("python3")));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
