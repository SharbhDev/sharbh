//! In-TUI `/report` composer modal wired to `srx_kernel::ReportEngine`.

use crate::TuiError;
use srx_kernel::{OfflineReportBundle, PathRedactionContext, ReportEngine, sha256_lower_hex};
use srx_policy::SecretMatcher;
use srx_proto::{
    EgressTier, ProtoVersion, ReportDraft, ReportKind, ReportSymptomKind, Sha256Digest, SurfaceKind,
};

/// Active editable field inside [`ReportComposerModal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ReportField {
    #[default]
    Title,
    Body,
    Kind,
    Symptom,
}

impl ReportField {
    /// Advances focus to the next editable report field.
    pub fn next(self) -> Self {
        match self {
            Self::Title => Self::Body,
            Self::Body => Self::Kind,
            Self::Kind => Self::Symptom,
            Self::Symptom => Self::Title,
        }
    }
}

/// Interactive `/report` modal state enforcing `INV-SURF-10` and `INV-SURF-25`.
#[derive(Clone, Debug)]
pub struct ReportComposerModal {
    pub kind: ReportKind,
    pub symptom_kind: Option<ReportSymptomKind>,
    pub surface: SurfaceKind,
    pub title: String,
    pub body: String,
    pub crate_scope: Option<String>,
    pub labels: Vec<String>,
    pub redaction_ctx: PathRedactionContext,
    pub egress: EgressTier,
    pub active_field: ReportField,
    pub preview_markdown: Option<String>,
    pub preview_sha256: Option<Sha256Digest>,
    pub confirmed_sha256: Option<Sha256Digest>,
    pub path_redaction_count: u32,
    pub secret_redaction_count: u32,
    pub warnings: Vec<String>,
    pub last_error: Option<String>,
    pub last_bundle: Option<OfflineReportBundle>,
}

impl ReportComposerModal {
    /// Opens a report composer modal with `AirgapLocal` fail-closed defaults.
    pub fn open(kind: ReportKind, redaction_ctx: PathRedactionContext) -> Self {
        let symptom_kind = match kind {
            ReportKind::Bug => Some(ReportSymptomKind::WrongResult),
            ReportKind::Feature => None,
        };
        Self {
            kind,
            symptom_kind,
            surface: SurfaceKind::Tui,
            title: String::new(),
            body: String::new(),
            crate_scope: None,
            labels: Vec::new(),
            redaction_ctx,
            egress: EgressTier::AirgapLocal,
            active_field: ReportField::Title,
            preview_markdown: None,
            preview_sha256: None,
            confirmed_sha256: None,
            path_redaction_count: 0,
            secret_redaction_count: 0,
            warnings: Vec::new(),
            last_error: None,
            last_bundle: None,
        }
    }

    /// Overrides origin surface for policy checks (e.g. `TvKiosk` denial tests).
    pub fn with_surface(mut self, surface: SurfaceKind) -> Self {
        self.surface = surface;
        self.invalidate_confirmation();
        self
    }

    /// Overrides egress tier for online filing authorization checks.
    pub fn with_egress(mut self, egress: EgressTier) -> Self {
        self.egress = egress;
        self.invalidate_confirmation();
        self
    }

    /// Updates report title and invalidates any previous digest confirmation.
    pub fn set_title(&mut self, title: impl Into<String>) {
        self.title = title.into();
        self.invalidate_confirmation();
    }

    /// Updates report body and invalidates any previous digest confirmation.
    pub fn set_body(&mut self, body: impl Into<String>) {
        self.body = body.into();
        self.invalidate_confirmation();
    }

    /// Updates bug symptom category and invalidates any previous digest confirmation.
    pub fn set_symptom(&mut self, symptom: Option<ReportSymptomKind>) {
        self.symptom_kind = symptom;
        self.invalidate_confirmation();
    }

    /// Clears stale preview, digest confirmation, and exported bundle state after any edit.
    fn invalidate_confirmation(&mut self) {
        self.preview_markdown = None;
        self.preview_sha256 = None;
        self.confirmed_sha256 = None;
        self.last_bundle = None;
    }

    /// Builds a [`ReportDraft`] from the current composer fields.
    pub fn build_draft(&self) -> ReportDraft {
        ReportDraft {
            schema_version: ProtoVersion::CURRENT,
            kind: self.kind,
            surface: self.surface,
            symptom_kind: self.symptom_kind,
            title: self.title.clone(),
            rendered_body: self.body.clone(),
            crate_scope: self.crate_scope.clone(),
            labels: self.labels.clone(),
        }
    }

    /// Scrubs secrets, redacts local paths, validates bounds, and prepares preview digest.
    pub fn prepare_preview(&mut self, matcher: &dyn SecretMatcher) -> Result<String, TuiError> {
        let raw = self.build_draft();
        let (scrubbed, secret_hits) = scrub_draft_secrets(&raw, matcher);
        let (sanitized, validated) =
            match ReportEngine::validate_and_redact(&scrubbed, &self.redaction_ctx, matcher) {
                Ok(pair) => pair,
                Err(e) => {
                    let detail = e.to_string();
                    self.last_error = Some(detail.clone());
                    self.preview_markdown = None;
                    self.preview_sha256 = None;
                    self.confirmed_sha256 = None;
                    return Err(TuiError::ReportRejected { detail });
                }
            };

        let hex = sha256_lower_hex(&validated.body_sha256);
        self.title = sanitized.title;
        self.body = sanitized.rendered_body;
        self.crate_scope = sanitized.crate_scope;
        self.labels = sanitized.labels;
        self.preview_markdown = Some(format!("# {}\n\n{}", self.title, self.body));
        self.preview_sha256 = Some(validated.body_sha256);
        self.confirmed_sha256 = None;
        self.path_redaction_count = validated.redaction_count;
        self.secret_redaction_count = secret_hits;
        self.warnings = validated.warnings;
        self.last_error = None;
        self.last_bundle = None;
        Ok(hex)
    }

    /// Validates draft without auto-scrubbing secrets (fails closed on secret residue).
    pub fn validate_strict(&mut self, matcher: &dyn SecretMatcher) -> Result<String, TuiError> {
        let draft = self.build_draft();
        let (sanitized, validated) =
            match ReportEngine::validate_and_redact(&draft, &self.redaction_ctx, matcher) {
                Ok(pair) => pair,
                Err(e) => {
                    let detail = e.to_string();
                    self.last_error = Some(detail.clone());
                    self.preview_markdown = None;
                    self.preview_sha256 = None;
                    self.confirmed_sha256 = None;
                    self.last_bundle = None;
                    return Err(TuiError::ReportRejected { detail });
                }
            };
        let hex = sha256_lower_hex(&validated.body_sha256);
        self.preview_markdown = Some(format!(
            "# {}\n\n{}",
            sanitized.title, sanitized.rendered_body
        ));
        self.preview_sha256 = Some(validated.body_sha256);
        self.confirmed_sha256 = None;
        self.last_bundle = None;
        self.path_redaction_count = validated.redaction_count;
        self.secret_redaction_count = 0;
        self.warnings = validated.warnings;
        self.last_error = None;
        Ok(hex)
    }

    /// Records explicit operator confirmation when `sha_hex` matches the preview digest.
    pub fn confirm_digest(&mut self, sha_hex: &str) -> Result<(), TuiError> {
        let expected = match self.preview_sha256 {
            Some(d) => d,
            None => {
                let detail = "prepare report preview before confirming digest".to_owned();
                self.last_error = Some(detail.clone());
                return Err(TuiError::ReportRejected { detail });
            }
        };
        let supplied = match parse_sha256_hex(sha_hex) {
            Ok(d) => d,
            Err(detail) => {
                self.last_error = Some(detail.clone());
                return Err(TuiError::ReportRejected { detail });
            }
        };
        if supplied.0 == [0u8; 32] {
            let detail = "body_sha256 cannot be all zeros".to_owned();
            self.last_error = Some(detail.clone());
            self.confirmed_sha256 = None;
            return Err(TuiError::ReportRejected { detail });
        }
        if !digests_eq_ct(&expected, &supplied) {
            let detail = "confirmed body_sha256 does not match preview digest".to_owned();
            self.last_error = Some(detail.clone());
            self.confirmed_sha256 = None;
            return Err(TuiError::ReportRejected { detail });
        }
        self.confirmed_sha256 = Some(supplied);
        self.last_error = None;
        Ok(())
    }

    /// Builds a sanitized offline bundle (`AirgapLocal`-safe) after digest confirmation.
    pub fn export_offline_bundle(
        &mut self,
        matcher: &dyn SecretMatcher,
    ) -> Result<OfflineReportBundle, TuiError> {
        let confirmed = match self.confirmed_sha256 {
            Some(d) => d,
            None => {
                let detail = "confirm body_sha256 before exporting offline bundle".to_owned();
                self.last_error = Some(detail.clone());
                return Err(TuiError::ReportRejected { detail });
            }
        };
        let draft = self.build_draft();
        let bundle = match ReportEngine::build_offline_bundle(
            &draft,
            &confirmed,
            &self.redaction_ctx,
            matcher,
        ) {
            Ok(b) => b,
            Err(e) => {
                let detail = e.to_string();
                self.last_error = Some(detail.clone());
                return Err(TuiError::ReportRejected { detail });
            }
        };
        self.last_bundle = Some(bundle.clone());
        self.last_error = None;
        Ok(bundle)
    }

    /// Authorizes online report filing after digest confirmation, policy, and egress checks.
    pub fn authorize_online(&mut self, matcher: &dyn SecretMatcher) -> Result<String, TuiError> {
        let confirmed = match self.confirmed_sha256 {
            Some(d) => d,
            None => {
                let detail = "confirm body_sha256 before authorizing online filing".to_owned();
                self.last_error = Some(detail.clone());
                return Err(TuiError::ReportRejected { detail });
            }
        };
        let draft = self.build_draft();
        let (_, validated) = match ReportEngine::authorize_online(
            &draft,
            &confirmed,
            self.egress,
            &self.redaction_ctx,
            matcher,
        ) {
            Ok(pair) => pair,
            Err(e) => {
                let detail = e.to_string();
                self.last_error = Some(detail.clone());
                return Err(TuiError::ReportRejected { detail });
            }
        };
        self.last_error = None;
        Ok(sha256_lower_hex(&validated.body_sha256))
    }
}

const fn is_invisible_format(ch: char) -> bool {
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
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn strip_ansi_and_invisibles(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    for next in chars.by_ref() {
                        if !('\x20'..='\x2F').contains(&next) {
                            break;
                        }
                    }
                }
                None => {}
            },
            '\u{009B}' => {
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
                while let Some(next) = chars.next() {
                    if next == '\x07' || next == '\u{009C}' {
                        break;
                    }
                    if next == '\x1b' && chars.peek() == Some(&'\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            _ => {
                if !is_invisible_format(ch) {
                    out.push(ch);
                }
            }
        }
    }
    out
}

fn scrub_draft_secrets(draft: &ReportDraft, matcher: &dyn SecretMatcher) -> (ReportDraft, u32) {
    let mut total: u32 = 0;
    let clean_title = strip_ansi_and_invisibles(&draft.title);
    let (title, n1) = matcher.redact(&clean_title);
    total = total.saturating_add(n1);
    let clean_body = strip_ansi_and_invisibles(&draft.rendered_body);
    let (rendered_body, n2) = matcher.redact(&clean_body);
    total = total.saturating_add(n2);
    let crate_scope = draft.crate_scope.as_deref().map(|scope| {
        let stripped = strip_ansi_and_invisibles(scope);
        let (clean, n) = matcher.redact(&stripped);
        total = total.saturating_add(n);
        clean
    });
    let labels = draft
        .labels
        .iter()
        .map(|label| {
            let stripped = strip_ansi_and_invisibles(label);
            let (clean, n) = matcher.redact(&stripped);
            total = total.saturating_add(n);
            clean
        })
        .collect();

    (
        ReportDraft {
            schema_version: draft.schema_version,
            kind: draft.kind,
            surface: draft.surface,
            symptom_kind: draft.symptom_kind,
            title,
            rendered_body,
            crate_scope,
            labels,
        },
        total,
    )
}

fn parse_sha256_hex(raw: &str) -> Result<Sha256Digest, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("body_sha256 must be exactly 64 hex characters".to_owned());
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pair = &trimmed[idx * 2..idx * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|e| format!("invalid sha256 byte: {e}"))?;
    }
    Ok(Sha256Digest(out))
}

fn digests_eq_ct(a: &Sha256Digest, b: &Sha256Digest) -> bool {
    let mut diff: u8 = 0;
    for (x, y) in a.0.iter().zip(b.0.iter()) {
        diff |= core::hint::black_box(*x ^ *y);
    }
    core::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_policy::LinearSecretMatcher;

    #[test]
    fn edits_invalidate_stale_preview_and_scrub_catches_ansi_split_secrets() -> Result<(), TuiError>
    {
        let matcher = LinearSecretMatcher::new();
        let mut modal = ReportComposerModal::open(ReportKind::Bug, PathRedactionContext::default());
        modal.set_title("Report title");
        modal.set_body("tok ghp_\x1b[31m1234567890abcdefghij1234567890123456\x1b[0m\u{202E}");
        let sha = modal.prepare_preview(&matcher)?;
        assert!(modal.secret_redaction_count >= 1);
        assert!(!modal.body.contains("ghp_1234567890"));
        assert!(!modal.body.contains("\x1b[31m"));
        assert!(!modal.body.contains('\u{202E}'));

        // Editing after preview invalidates both preview and digest confirmation.
        modal.set_body("mutated after preview");
        assert!(modal.preview_markdown.is_none());
        assert!(modal.preview_sha256.is_none());
        assert!(modal.confirm_digest(&sha).is_err());

        // validate_strict resets stale secret_redaction_count.
        let _ = modal.validate_strict(&matcher)?;
        assert_eq!(modal.secret_redaction_count, 0);
        Ok(())
    }
}
