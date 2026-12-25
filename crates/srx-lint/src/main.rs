#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! CLI binary for `srx-lint` (ASD-STE100 Issue 9 prose linter).

use srx_lint::{
    DefaultSteLinter, DictSourceOrigin, ExternalDictPolicy, LintSeverity, MAX_DOCUMENT_BYTES,
    MAX_LINT_DIR_FILES, SteGlossary, decode_hex_32, discover_markdown_files, load_external_dict,
    load_glossary_file, read_bounded_regular_file, run_two_halves_self_test,
    to_sarif_json_with_sources,
};
use std::collections::BTreeMap;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

struct ParsedArgs {
    help: bool,
    version: bool,
    json: bool,
    sarif: bool,
    errors_only: bool,
    self_test: bool,
    stdin: bool,
    stdin_name: Option<String>,
    glossary: Option<PathBuf>,
    dict_path: Option<PathBuf>,
    dict_sha256: Option<[u8; 32]>,
    dirs: Vec<PathBuf>,
    files: Vec<String>,
}

const MAX_STDIN_NAME_BYTES: usize = 256;
const MAX_CLI_DIRS: usize = 64;

fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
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

fn validate_cli_path(val: &str, flag: &str) -> Result<(), String> {
    if val.is_empty() || val != val.trim() {
        return Err(format!(
            "{flag} must be non-empty without leading or trailing whitespace"
        ));
    }
    if val
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
    {
        return Err(format!(
            "{flag} must not contain control or invisible characters"
        ));
    }
    Ok(())
}

fn validate_stdin_name(val: &str) -> Result<(), String> {
    if val.is_empty() || val.len() > MAX_STDIN_NAME_BYTES || val != val.trim() {
        return Err(format!(
            "--stdin-name must be 1..={MAX_STDIN_NAME_BYTES} trimmed bytes"
        ));
    }
    if val
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
    {
        return Err("--stdin-name must not contain control or invisible characters".to_owned());
    }
    if val.starts_with('/')
        || val.starts_with('\\')
        || val.contains(':')
        || val.split(['/', '\\']).any(|seg| seg == "..")
    {
        return Err(
            "--stdin-name must be relative without drive prefixes or '..' segments".to_owned(),
        );
    }
    Ok(())
}

fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('\x40'..='\x7E').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some('P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if c.is_control() || is_invisible_format(c) || ('\u{0080}'..='\u{009F}').contains(&c) {
            continue;
        }
        out.push(c);
    }
    out
}

fn print_help() {
    println!("srx-lint - Pure-Rust ASD-STE100 Issue 9 prose linter");
    println!();
    println!("USAGE:");
    println!(
        "  srx-lint [--json | --sarif] [--errors-only] [--glossary <path>] [--asd-dict-path <path>] [--asd-dict-sha256 <hex>] [--dir <dir>]... [--] [<file>...]"
    );
    println!(
        "  srx-lint [--json | --sarif] [--errors-only] [--glossary <path>] [--asd-dict-path <path>] [--asd-dict-sha256 <hex>] --stdin [--stdin-name <name>]"
    );
    println!("  srx-lint --self-test [--json]");
    println!("  srx-lint --help");
    println!("  srx-lint --version");
}

fn parse_args(raw: &[String]) -> Result<ParsedArgs, String> {
    let mut parsed = ParsedArgs {
        help: false,
        version: false,
        json: false,
        sarif: false,
        errors_only: false,
        self_test: false,
        stdin: false,
        stdin_name: None,
        glossary: None,
        dict_path: None,
        dict_sha256: None,
        dirs: Vec::new(),
        files: Vec::new(),
    };
    let mut end_of_flags = false;
    let mut i = 0usize;
    while i < raw.len() {
        let arg = &raw[i];
        if end_of_flags {
            validate_cli_path(arg, "input file")?;
            parsed.files.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--" => end_of_flags = true,
            "-h" | "--help" => parsed.help = true,
            "-V" | "--version" => parsed.version = true,
            "--json" => parsed.json = true,
            "--sarif" => parsed.sarif = true,
            "--errors-only" => parsed.errors_only = true,
            "--self-test" => parsed.self_test = true,
            "--stdin" => parsed.stdin = true,
            "--stdin-name" => {
                if parsed.stdin_name.is_some() {
                    return Err("duplicate flag: --stdin-name".to_owned());
                }
                let val = take_next_value(raw, &mut i, "--stdin-name")?;
                validate_stdin_name(val)?;
                parsed.stdin_name = Some(val.to_owned());
            }
            "--dir" => {
                let val = take_next_value(raw, &mut i, "--dir")?;
                validate_cli_path(val, "--dir")?;
                parsed.dirs.push(PathBuf::from(val));
            }
            "--glossary" => {
                if parsed.glossary.is_some() {
                    return Err("duplicate flag: --glossary".to_owned());
                }
                let val = take_next_value(raw, &mut i, "--glossary")?;
                validate_cli_path(val, "--glossary")?;
                parsed.glossary = Some(PathBuf::from(val));
            }
            "--asd-dict-path" => {
                if parsed.dict_path.is_some() {
                    return Err("duplicate flag: --asd-dict-path".to_owned());
                }
                let val = take_next_value(raw, &mut i, "--asd-dict-path")?;
                validate_cli_path(val, "--asd-dict-path")?;
                parsed.dict_path = Some(PathBuf::from(val));
            }
            "--asd-dict-sha256" => {
                if parsed.dict_sha256.is_some() {
                    return Err("duplicate flag: --asd-dict-sha256".to_owned());
                }
                let val = take_next_value(raw, &mut i, "--asd-dict-sha256")?;
                let decoded = decode_hex_32(val)
                    .ok_or_else(|| "--asd-dict-sha256 must be 64 hex characters".to_owned())?;
                if decoded == [0u8; 32] {
                    return Err("--asd-dict-sha256 must not be all-zero".to_owned());
                }
                parsed.dict_sha256 = Some(decoded);
            }
            other => {
                if let Some(val) = other.strip_prefix("--dir=") {
                    if val.is_empty() {
                        return Err("missing value for --dir".to_owned());
                    }
                    validate_cli_path(val, "--dir")?;
                    parsed.dirs.push(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("--stdin-name=") {
                    if parsed.stdin_name.is_some() {
                        return Err("duplicate flag: --stdin-name".to_owned());
                    }
                    validate_stdin_name(val)?;
                    parsed.stdin_name = Some(val.to_owned());
                } else if let Some(val) = other.strip_prefix("--glossary=") {
                    if parsed.glossary.is_some() {
                        return Err("duplicate flag: --glossary".to_owned());
                    }
                    if val.is_empty() {
                        return Err("missing value for --glossary".to_owned());
                    }
                    validate_cli_path(val, "--glossary")?;
                    parsed.glossary = Some(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("--asd-dict-path=") {
                    if parsed.dict_path.is_some() {
                        return Err("duplicate flag: --asd-dict-path".to_owned());
                    }
                    if val.is_empty() {
                        return Err("missing value for --asd-dict-path".to_owned());
                    }
                    validate_cli_path(val, "--asd-dict-path")?;
                    parsed.dict_path = Some(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("--asd-dict-sha256=") {
                    if parsed.dict_sha256.is_some() {
                        return Err("duplicate flag: --asd-dict-sha256".to_owned());
                    }
                    if val.is_empty() {
                        return Err("missing value for --asd-dict-sha256".to_owned());
                    }
                    let decoded = decode_hex_32(val)
                        .ok_or_else(|| "--asd-dict-sha256 must be 64 hex characters".to_owned())?;
                    if decoded == [0u8; 32] {
                        return Err("--asd-dict-sha256 must not be all-zero".to_owned());
                    }
                    parsed.dict_sha256 = Some(decoded);
                } else if other.starts_with('-') {
                    return Err(format!("unknown flag: {other}"));
                } else {
                    validate_cli_path(other, "input file")?;
                    parsed.files.push(other.to_owned());
                }
            }
        }
        i += 1;
    }

    if !parsed.help && !parsed.version {
        if parsed.json && parsed.sarif {
            return Err("Do not combine --json and --sarif.".to_owned());
        }
        if parsed.self_test && parsed.sarif {
            return Err("Do not combine --self-test and --sarif.".to_owned());
        }
        if parsed.self_test
            && (!parsed.files.is_empty()
                || !parsed.dirs.is_empty()
                || parsed.stdin
                || parsed.stdin_name.is_some()
                || parsed.errors_only
                || parsed.glossary.is_some()
                || parsed.dict_path.is_some()
                || parsed.dict_sha256.is_some())
        {
            return Err("--self-test accepts only --json.".to_owned());
        }
        if parsed.stdin_name.is_some() && !parsed.stdin {
            return Err("--stdin-name requires --stdin".to_owned());
        }
        if parsed.stdin && (!parsed.files.is_empty() || !parsed.dirs.is_empty()) {
            return Err("Do not combine --stdin with input files or --dir.".to_owned());
        }
        if parsed.dict_sha256.is_some() && parsed.dict_path.is_none() {
            return Err("--asd-dict-sha256 requires --asd-dict-path".to_owned());
        }
        if parsed.dirs.len() > MAX_CLI_DIRS {
            return Err(format!("--dir count exceeds {MAX_CLI_DIRS}"));
        }
        if parsed.files.len() > MAX_LINT_DIR_FILES {
            return Err(format!("input file count exceeds {MAX_LINT_DIR_FILES}"));
        }
        if !parsed.self_test && !parsed.stdin && parsed.dirs.is_empty() && parsed.files.is_empty() {
            return Err(
                "provide at least one input file, --dir, --stdin, or --self-test".to_owned(),
            );
        }
    }

    Ok(parsed)
}

fn take_next_value<'a>(raw: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    let Some(val) = raw.get(*idx + 1) else {
        return Err(format!("missing value for {flag}"));
    };
    if val.is_empty() {
        return Err(format!("missing value for {flag}"));
    }
    *idx += 1;
    Ok(val.as_str())
}

fn read_bounded_stdin(max_bytes: u64) -> Result<String, String> {
    let mut buf = Vec::new();
    io::stdin()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read stdin: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("stdin exceeds {max_bytes} byte limit"));
    }
    String::from_utf8(buf).map_err(|_| "stdin is not valid UTF-8".to_owned())
}

fn main() -> ExitCode {
    let mut raw = Vec::new();
    for os in std::env::args_os().skip(1) {
        match os.into_string() {
            Ok(s) => raw.push(s),
            Err(_) => {
                eprintln!("ERROR: command arguments must be valid UTF-8");
                return ExitCode::from(2);
            }
        }
    }
    let args = match parse_args(&raw) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("ERROR: {}", sanitize_terminal_text(&msg));
            return ExitCode::from(2);
        }
    };

    if args.help {
        print_help();
        return ExitCode::SUCCESS;
    }
    if args.version {
        println!("srx-lint {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let linter = DefaultSteLinter::default();

    if args.self_test {
        let report = match run_two_halves_self_test(&linter) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("ERROR: {}", sanitize_terminal_text(&e.to_string()));
                return ExitCode::from(2);
            }
        };
        if args.json {
            match serde_json::to_string_pretty(&report) {
                Ok(s) => println!("{s}"),
                Err(e) => {
                    eprintln!("ERROR: {}", sanitize_terminal_text(&e.to_string()));
                    return ExitCode::from(2);
                }
            }
        } else {
            for r in &report.rules {
                println!(
                    "{}: planted={} clean={} offsets={} passed={}",
                    r.rule_id,
                    r.planted_positive_caught,
                    r.clean_twin_passed,
                    r.offsets_exact,
                    r.passed
                );
            }
            if let Some(code) = &report.inert_code {
                println!("status=fail code={code}");
            } else {
                println!("status=ok rules={}", report.rules.len());
            }
        }
        return if report.passed {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }

    let glossary = match args.glossary {
        Some(path) => match load_glossary_file(&path) {
            Ok(g) => g,
            Err(e) => {
                eprintln!("ERROR: {}", sanitize_terminal_text(&e.to_string()));
                return ExitCode::from(2);
            }
        },
        None => SteGlossary::default(),
    };

    let ext_dict = ExternalDictPolicy {
        source_origin: if args.dict_path.is_some() {
            DictSourceOrigin::CliFlag
        } else {
            DictSourceOrigin::None
        },
        dict_path: args.dict_path,
        expected_sha256: args.dict_sha256,
    };

    // Load and verify the external dictionary once per run before file checks.
    let loaded_dict = match load_external_dict(&ext_dict) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: {}", sanitize_terminal_text(&e.to_string()));
            return ExitCode::from(2);
        }
    };

    let mut all_diags = Vec::new();
    let mut source_bufs: Vec<(String, String)> = Vec::new();
    if args.stdin {
        let content = match read_bounded_stdin(MAX_DOCUMENT_BYTES) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ERROR: {}", sanitize_terminal_text(&e));
                return ExitCode::from(2);
            }
        };
        let label = args.stdin_name.as_deref().unwrap_or("<stdin>");
        match linter.lint_document_with_loaded_dict(
            label,
            &content,
            &glossary,
            loaded_dict.as_ref(),
        ) {
            Ok(mut diags) => all_diags.append(&mut diags),
            Err(e) => {
                eprintln!("ERROR: {}", sanitize_terminal_text(&e.to_string()));
                return ExitCode::from(2);
            }
        }
        if args.sarif {
            source_bufs.push((label.to_owned(), content));
        }
    } else {
        let mut target_files = args.files;
        for dir in &args.dirs {
            let found = match discover_markdown_files(dir) {
                Ok(list) => list,
                Err(e) => {
                    eprintln!(
                        "ERROR: failed to scan {}: {}",
                        sanitize_terminal_text(&dir.display().to_string()),
                        sanitize_terminal_text(&e.to_string())
                    );
                    return ExitCode::from(2);
                }
            };
            for path in found {
                if target_files.len() >= MAX_LINT_DIR_FILES {
                    eprintln!("ERROR: input file count exceeds {MAX_LINT_DIR_FILES}");
                    return ExitCode::from(2);
                }
                let Some(s) = path.to_str() else {
                    eprintln!("ERROR: discovered path is not valid UTF-8");
                    return ExitCode::from(2);
                };
                target_files.push(s.to_owned());
            }
        }
        let mut seen_files = std::collections::BTreeSet::new();
        for file in &target_files {
            if !seen_files.insert(file.as_str()) {
                continue;
            }
            if seen_files.len() > MAX_LINT_DIR_FILES {
                eprintln!("ERROR: input file count exceeds {MAX_LINT_DIR_FILES}");
                return ExitCode::from(2);
            }
            let bytes = match read_bounded_regular_file(Path::new(file), MAX_DOCUMENT_BYTES) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!(
                        "ERROR: failed to read {}: {}",
                        sanitize_terminal_text(file),
                        sanitize_terminal_text(&e.to_string())
                    );
                    return ExitCode::from(2);
                }
            };
            let content = match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(_) => {
                    eprintln!(
                        "ERROR: failed to read {}: file is not valid UTF-8",
                        sanitize_terminal_text(file)
                    );
                    return ExitCode::from(2);
                }
            };
            match linter.lint_document_with_loaded_dict(
                file,
                &content,
                &glossary,
                loaded_dict.as_ref(),
            ) {
                Ok(mut diags) => all_diags.append(&mut diags),
                Err(e) => {
                    eprintln!("ERROR: {}", sanitize_terminal_text(&e.to_string()));
                    return ExitCode::from(2);
                }
            }
            if args.sarif {
                source_bufs.push((file.clone(), content));
            }
        }
    }

    if args.errors_only {
        all_diags.retain(|d| d.severity == LintSeverity::Error);
    }
    all_diags.sort_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.start.0.cmp(&b.start.0))
            .then_with(|| a.end.0.cmp(&b.end.0))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.message.cmp(&b.message))
    });

    if args.sarif {
        let sources: BTreeMap<String, &str> = source_bufs
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str()))
            .collect();
        match to_sarif_json_with_sources(&all_diags, &sources) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("ERROR: {}", sanitize_terminal_text(&e.to_string()));
                return ExitCode::from(2);
            }
        }
    } else if args.json {
        match serde_json::to_string_pretty(&all_diags) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("ERROR: {}", sanitize_terminal_text(&e.to_string()));
                return ExitCode::from(2);
            }
        }
    } else {
        for d in &all_diags {
            println!(
                "{}:{}:{} [{}] {}",
                sanitize_terminal_text(&d.rel_path),
                d.start.0,
                d.end.0,
                sanitize_terminal_text(&d.rule_id),
                sanitize_terminal_text(&d.message)
            );
        }
    }

    if all_diags.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_path_and_stdin_name_reject_padding_invisibles_and_line_seps() {
        assert!(validate_stdin_name("docs/guide.md").is_ok());
        for bad in [
            " docs/guide.md",
            "/etc/passwd",
            "C:guide.md",
            "docs/bad\u{2028}.md",
            "docs/bad\u{E0001}.md",
        ] {
            assert!(validate_stdin_name(bad).is_err());
        }

        assert!(validate_cli_path("../../.srx/ste-glossary.toml", "--glossary").is_ok());
        for bad in [
            " docs",
            "docs\u{202E}",
            "docs\u{2029}",
            "docs\u{E0020}",
            "docs\n",
        ] {
            assert!(validate_cli_path(bad, "--dir").is_err());
        }
    }
}
