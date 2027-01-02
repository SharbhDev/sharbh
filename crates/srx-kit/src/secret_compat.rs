//! Target-gated secret-matcher facade delegating pure Layer 0 helpers to `sutrh::secret_compat`
//! and bridging `srx_policy::LinearSecretMatcher` on native `kit-ade` builds.

#[cfg(all(not(target_arch = "wasm32"), feature = "kit-ade"))]
pub use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};

#[cfg(not(all(not(target_arch = "wasm32"), feature = "kit-ade")))]
pub use sutrh::secret_compat::{LinearSecretMatcher, ScrubStatus, SecretMatcher};

#[cfg(any(feature = "kit-ade", feature = "kit-shell"))]
pub(crate) use sutrh::secret_compat::is_bidi_or_invisible_control;

#[cfg(any(feature = "kit-shell", test))]
pub(crate) use sutrh::secret_compat::strip_unsafe_before_redact;

#[cfg(all(not(target_arch = "wasm32"), feature = "kit-ade"))]
struct PolicyMatcherBridge<'a, M>(&'a M);

#[cfg(all(not(target_arch = "wasm32"), feature = "kit-ade"))]
impl<M: SecretMatcher> sutrh::secret_compat::SecretMatcher for PolicyMatcherBridge<'_, M> {
    fn scan(&self, bytes: &[u8]) -> sutrh::secret_compat::ScrubStatus {
        match self.0.scan(bytes) {
            ScrubStatus::Clean => sutrh::secret_compat::ScrubStatus::Clean,
            ScrubStatus::SecretFound { .. } => sutrh::secret_compat::ScrubStatus::SecretFound {
                rule: "srx-policy-match",
            },
        }
    }

    fn redact(&self, input: &str) -> (String, u32) {
        self.0.redact(input)
    }
}

/// Evaluates standard/soft CSI stripping before and after raw redaction and selects the
/// candidate with the highest `[REDACTED:SRX]` count (tie-breaking toward `std_pre`).
#[cfg(all(not(target_arch = "wasm32"), feature = "kit-ade"))]
pub(crate) fn scrub_ui_text_csi_safe<M: SecretMatcher>(matcher: &M, bounded: &str) -> String {
    sutrh::secret_compat::scrub_ui_text_csi_safe(&PolicyMatcherBridge(matcher), bounded)
}

#[cfg(all(target_arch = "wasm32", feature = "kit-ade"))]
pub(crate) use sutrh::secret_compat::scrub_ui_text_csi_safe;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_matcher_redacts_ansi_and_tag_obfuscated_token() {
        let raw = "ghp_\x1b[31m\u{E0001}\u{3164}1234567890abcdefghij1234567890123456\x1b[0m";
        let clean = strip_unsafe_before_redact(raw);
        assert_eq!(clean, "ghp_1234567890abcdefghij1234567890123456");
        let (redacted, count) = LinearSecretMatcher::new().redact(&clean);
        assert_eq!(count, 1);
        assert!(!redacted.contains("ghp_1234567890"));
    }
}
