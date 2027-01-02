//! Facade re-exporting pure `shodh::disasm` plus `worker`-gated `srx-policy` secret scrubbing.

pub use shodh::disasm::{
    AnsiDebugConsole, ConsoleCategory, ConsoleEntry, DisassemblyInstruction, DisassemblyView,
    MAX_CONSOLE_ENTRIES, MAX_CONSOLE_LINE_BYTES, MAX_DISASM_INSTRUCTIONS, is_invisible_format,
    strip_all_escapes_and_controls,
};

#[cfg(not(feature = "worker"))]
pub use shodh::disasm::scrub_debug_secrets_pure;

/// Redacts `LinearSecretMatcher` tokens plus case-insensitive `Bearer`/`Basic`,
/// key=value / header:value credentials, and raw `eyJ...` JWT tokens.
#[cfg(feature = "worker")]
pub fn scrub_debug_secrets(
    matcher: &srx_policy::LinearSecretMatcher,
    input: &str,
) -> (String, u32) {
    use srx_policy::SecretMatcher;
    let stripped: String = input.chars().filter(|c| !is_invisible_format(*c)).collect();
    let (text, count) = matcher.redact(&stripped);
    shodh::disasm::scrub_common_secret_patterns(text, count)
}

#[cfg(all(test, feature = "worker"))]
mod tests {
    use super::*;

    #[test]
    fn scrub_blocks_unicode_tag_split_secrets_and_extra_auth_headers() {
        let matcher = srx_policy::LinearSecretMatcher::new();
        let tag_split = "ghp_123456\u{E0001}7890abcdefghijklmnop";
        let (clean, count) = scrub_debug_secrets(&matcher, tag_split);
        assert!(count >= 1);
        assert!(!clean.contains("ghp_123456"));

        let hdrs = "Proxy-Authorization: secret_proxy_tok Cookie: sid=abc123 apikey=raw999";
        let (clean_hdrs, hdr_count) = scrub_debug_secrets(&matcher, hdrs);
        assert!(hdr_count >= 3);
        assert!(!clean_hdrs.contains("secret_proxy_tok"));
        assert!(!clean_hdrs.contains("sid=abc123"));
        assert!(!clean_hdrs.contains("raw999"));
    }
}
