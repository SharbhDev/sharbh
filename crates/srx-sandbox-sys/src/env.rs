//! Environment scrubbing so child processes receive zero ambient secrets.

use std::collections::BTreeMap;

const MAX_ENV_KEY_BYTES: usize = 256;
const MAX_ENV_VALUE_BYTES: usize = 64 * 1024;

const BLOCKED_EXACT: &[&str] = &[
    "SSH_AUTH_SOCK",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "OPENROUTER_API_KEY",
    "HUGGING_FACE_HUB_TOKEN",
    "HF_TOKEN",
    "NPM_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "PYPI_API_TOKEN",
    "DOCKER_AUTH_CONFIG",
    "KUBECONFIG",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "ZDOTDIR",
    "IFS",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PYTHONINSPECT",
    "RUBYOPT",
    "PERL5OPT",
    "PERL5DB",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "DATABASE_URL",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_PROXY_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "PYTHONPATH",
    "PYTHONHOME",
    "PERL5LIB",
    "PERLLIB",
    "RUBYLIB",
    "NODE_PATH",
    "CLASSPATH",
];

const BLOCKED_SUFFIXES: &[&str] = &[
    "_API_KEY",
    "_TOKEN",
    "_SECRET",
    "_SECRET_KEY",
    "_ACCESS_KEY",
    "_SIGNING_KEY",
    "_ENCRYPTION_KEY",
    "_PASSWORD",
    "_PASSWD",
    "_CREDENTIAL",
    "_PRIVATE_KEY",
    "_COOKIE",
    "_DSN",
    "_AUTH",
];

const BLOCKED_PREFIXES: &[&str] = &[
    "AZURE_",
    "AWS_",
    "SSH_",
    "GCP_",
    "CLOUDSDK_",
    "LD_",
    "DYLD_",
    "BASH_FUNC_",
    "SRX_RECONNECT_",
    "SRX_MASTER_KEY",
];

fn is_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch,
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

/// Returns `true` when `key` matches a blocked secret, loader, or invalid variable name.
pub fn is_blocked_env_key(key: &str) -> bool {
    if key.is_empty()
        || key.len() > MAX_ENV_KEY_BYTES
        || key.trim() != key
        || key.contains('=')
        || key
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_invisible_or_bidi(c))
    {
        return true;
    }
    let upper = key.to_ascii_uppercase();
    if BLOCKED_EXACT.contains(&upper.as_str()) {
        return true;
    }
    if BLOCKED_PREFIXES.iter().any(|p| upper.starts_with(p)) {
        return true;
    }
    if BLOCKED_SUFFIXES.iter().any(|s| upper.ends_with(s)) {
        return true;
    }
    false
}

/// Filters an explicit child environment map and drops all secret keys and NUL/oversized values.
///
/// Never reads ambient environment variables from the host process.
pub fn scrub_child_env(explicit: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    explicit
        .iter()
        .filter(|(k, v)| {
            !is_blocked_env_key(k) && v.len() <= MAX_ENV_VALUE_BYTES && !v.contains('\0')
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_bash_func_shell_injection_invisibles_and_oversized_entries() {
        let huge_key = "A".repeat(MAX_ENV_KEY_BYTES + 1);
        for key in [
            "BASH_FUNC_evil%%",
            "ZDOTDIR",
            "IFS",
            "GIT_SSH",
            "GIT_CONFIG_GLOBAL",
            "PYTHONINSPECT",
            "PERL5DB",
            " PATH",
            "PATH ",
            "PA\u{200B}TH",
            "PATH\u{E0041}",
            "PATH\u{0085}",
            huge_key.as_str(),
        ] {
            assert!(is_blocked_env_key(key), "expected {key:?} to be blocked");
        }

        let mut env = BTreeMap::new();
        env.insert("SAFE_VAR".to_owned(), "ok".to_owned());
        env.insert("TOO_BIG".to_owned(), "x".repeat(MAX_ENV_VALUE_BYTES + 1));
        env.insert("BASH_FUNC_x%%".to_owned(), "() { id; }".to_owned());
        let clean = scrub_child_env(&env);
        assert_eq!(clean.len(), 1);
        assert_eq!(clean.get("SAFE_VAR").map(String::as_str), Some("ok"));
    }
}
