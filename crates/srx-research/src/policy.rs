use crate::json::JsonValue;
use crate::model::{GradeConfidence, LEDGER_REL_PATH, TrustTier, current_epoch_secs};
use std::fs;
use std::path::Path;

pub const POLICY_VERSION: &str = "sharbh.reuse-policy/v1";

pub const VALID_CONFIDENCE_DOMAINS: &[&str] = &[
    "tier-default",
    "risk-of-bias",
    "inconsistency",
    "indirectness",
    "imprecision",
    "publication-bias",
    "replicated",
    "dose-response",
    "admission-against-interest",
];

pub const UPGRADE_DOMAINS: &[&str] = &["replicated", "dose-response", "admission-against-interest"];

pub const FORBIDDEN_STE_TERMS: &[&str] = &[
    "utilize", "leverage", "ensure", "don't", "won't", "can't", "it's", "isn't", "aren't",
];

pub const HANGING_TAILS: &[&str] = &[
    "of.",
    "for.",
    "the.",
    "and.",
    "in.",
    "to.",
    "as.",
    "toward.",
    "towards.",
    "from.",
    "with.",
    "that.",
    "which.",
    "yet.",
    "but.",
    "or.",
    "by.",
    "on.",
    "at.",
    "into.",
    "a.",
    "an.",
    "its.",
    "their.",
    "particularly.",
];

pub const CORRUPT_PHRASES: &[&str] = &["use degrade", "support use", "to support use"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceClassPolicy {
    pub name: &'static str,
    /// `None` means immutable (never due again once fetched).
    pub ttl_secs: Option<u64>,
    pub mirrorable: bool,
}

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;

pub const SOURCE_CLASSES: &[SourceClassPolicy] = &[
    SourceClassPolicy {
        name: "arxiv-versioned",
        ttl_secs: None,
        mirrorable: true,
    },
    SourceClassPolicy {
        name: "doi-published",
        ttl_secs: None,
        mirrorable: true,
    },
    SourceClassPolicy {
        name: "standards-rfc",
        ttl_secs: None,
        mirrorable: true,
    },
    SourceClassPolicy {
        name: "pinned-commit",
        ttl_secs: None,
        mirrorable: true,
    },
    SourceClassPolicy {
        name: "arxiv-listing",
        ttl_secs: Some(DAY),
        mirrorable: false,
    },
    SourceClassPolicy {
        name: "openalex-query",
        ttl_secs: Some(DAY),
        mirrorable: false,
    },
    SourceClassPolicy {
        name: "crossref-query",
        ttl_secs: Some(DAY),
        mirrorable: false,
    },
    SourceClassPolicy {
        name: "openreview-forum",
        ttl_secs: Some(72 * HOUR),
        mirrorable: false,
    },
    SourceClassPolicy {
        name: "leaderboard",
        ttl_secs: Some(72 * HOUR),
        mirrorable: false,
    },
    SourceClassPolicy {
        name: "model-card",
        ttl_secs: Some(72 * HOUR),
        mirrorable: false,
    },
    SourceClassPolicy {
        name: "web-spec",
        ttl_secs: Some(7 * DAY),
        mirrorable: false,
    },
];

pub fn lookup_source_class(name: &str) -> Result<SourceClassPolicy, String> {
    SOURCE_CLASSES
        .iter()
        .copied()
        .find(|p| p.name == name)
        .ok_or_else(|| {
            let names: Vec<&str> = SOURCE_CLASSES.iter().map(|p| p.name).collect();
            format!(
                "unknown source class `{name}`; valid names: {}",
                names.join(", ")
            )
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DueStatus {
    Fresh,
    Due,
}

/// Evaluate whether an observation at `observed_epoch` is still fresh at `now_epoch`.
pub fn evaluate_due(
    policy: SourceClassPolicy,
    observed_epoch: Option<u64>,
    now_epoch: u64,
) -> DueStatus {
    let Some(observed) = observed_epoch else {
        return DueStatus::Due;
    };
    let Some(ttl) = policy.ttl_secs else {
        return DueStatus::Fresh;
    };
    if now_epoch.saturating_sub(observed) > ttl {
        DueStatus::Due
    } else {
        DueStatus::Fresh
    }
}

/// Validate that a GRADE confidence value satisfies Trust Tier defaults and domain rules.
pub fn validate_grade(
    tier: TrustTier,
    grade: GradeConfidence,
    domains: &[String],
) -> Result<(), String> {
    let Some(default_grade) = tier.default_grade() else {
        return Err(format!(
            "trust tier `{}` cannot anchor an admitted record",
            tier.as_str()
        ));
    };
    if domains.is_empty() {
        return Err("confidence_domains must contain at least one domain".to_owned());
    }
    for d in domains {
        if !VALID_CONFIDENCE_DOMAINS.contains(&d.as_str()) {
            return Err(format!("invalid confidence domain `{d}`"));
        }
    }
    if grade.rank() > default_grade.rank() {
        let has_upgrade = domains
            .iter()
            .any(|d| UPGRADE_DOMAINS.contains(&d.as_str()));
        if !has_upgrade {
            return Err(format!(
                "grade `{}` exceeds tier `{}` default `{}` without an upgrade domain",
                grade.as_str(),
                tier.as_str(),
                default_grade.as_str()
            ));
        }
    }
    Ok(())
}

/// Detect truncated or corrupted abstract snippets.
pub fn find_shallow_prose_issue(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some("prose field is empty".to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    for phrase in CORRUPT_PHRASES {
        if lower.contains(phrase) {
            return Some(format!("contains corrupted phrase `{phrase}`"));
        }
    }
    let last_token = lower.split_whitespace().next_back().unwrap_or("");
    for tail in HANGING_TAILS {
        if last_token == *tail {
            return Some(format!("ends with truncated hanging token `{tail}`"));
        }
    }
    None
}

/// Detect forbidden ASD-STE100 filler verbs and contractions outside inline code.
pub fn find_ste_violation(text: &str) -> Option<&'static str> {
    let cleaned = strip_inline_code(text).to_ascii_lowercase();
    FORBIDDEN_STE_TERMS
        .iter()
        .copied()
        .find(|term| contains_word(&cleaned, term))
}

fn strip_inline_code(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_code = false;
    for ch in line.chars() {
        if ch == '`' {
            in_code = !in_code;
        } else if !in_code {
            out.push(ch);
        }
    }
    out
}

pub fn contains_word(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        let prev_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let next_ok = end == haystack.len()
            || !haystack[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if prev_ok && next_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Load local consultation timestamps from `.srx/research-ledger.json`.
pub fn load_ledger(root: &Path) -> JsonValue {
    let path = root.join(LEDGER_REL_PATH);
    let Ok(text) =
        crate::fetch::read_bounded_utf8_nofollow(&path, crate::fetch::MAX_RESEARCH_DOC_BYTES)
    else {
        let mut obj = JsonValue::empty_object();
        obj.set("schema", JsonValue::String(POLICY_VERSION.to_owned()));
        obj.set("entries", JsonValue::empty_object());
        return obj;
    };
    JsonValue::parse(&text).unwrap_or_else(|_| {
        let mut obj = JsonValue::empty_object();
        obj.set("schema", JsonValue::String(POLICY_VERSION.to_owned()));
        obj.set("entries", JsonValue::empty_object());
        obj
    })
}

pub fn ledger_key(class: &str, query: &str) -> String {
    let norm: Vec<&str> = query.split_whitespace().collect();
    format!("{class}::{}", norm.join(" "))
}

pub fn check_ledger_due(
    root: &Path,
    class: &str,
    query: &str,
) -> Result<(DueStatus, Option<u64>), String> {
    let policy = lookup_source_class(class)?;
    let ledger = load_ledger(root);
    let key = ledger_key(class, query);
    let observed = ledger.get("entries").and_then(|e| e.get_u64(&key));
    let status = evaluate_due(policy, observed, current_epoch_secs());
    Ok((status, observed))
}

pub fn record_ledger_consultation(root: &Path, class: &str, query: &str) -> Result<(), String> {
    let _policy = lookup_source_class(class)?;
    let mut ledger = load_ledger(root);
    let key = ledger_key(class, query);
    let now = current_epoch_secs();
    let mut entries_obj = match ledger.get("entries").and_then(JsonValue::as_object) {
        Some(existing) => JsonValue::Object(existing.to_vec()),
        None => JsonValue::empty_object(),
    };
    entries_obj.set(&key, JsonValue::Int(now as i64));
    ledger.set("schema", JsonValue::String(POLICY_VERSION.to_owned()));
    ledger.set("entries", entries_obj);

    let path = root.join(LEDGER_REL_PATH);
    if let Some(parent) = path.parent() {
        crate::fetch::reject_if_symlink(parent)?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    crate::fetch::write_file_atomic(&path, ledger.to_pretty_string().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!("srx-research-policy-{label}-{}-{nanos}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn ledger_round_trip_writes_atomically() {
        let dir = unique_tmp_dir("roundtrip");
        let res = record_ledger_consultation(&dir, "arxiv-listing", "transformer kv cache");
        assert!(res.is_ok(), "expected ledger write ok: {res:?}");
        let ledger = load_ledger(&dir);
        let key = ledger_key("arxiv-listing", "transformer kv cache");
        let observed = ledger.get("entries").and_then(|e| e.get_u64(&key));
        let _ = fs::remove_dir_all(&dir);
        assert!(observed.is_some(), "expected recorded timestamp in ledger");
    }

    #[cfg(unix)]
    #[test]
    fn ledger_rejects_symlink_target_and_symlink_read() {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp_dir("symlink");
        let srx_dir = dir.join(".srx");
        let _ = fs::create_dir_all(&srx_dir);
        let real = dir.join("real.json");
        let _ = fs::write(
            &real,
            r#"{"schema":"sharbh.reuse-policy/v1","entries":{"arxiv-listing::test":123}}"#,
        );
        let link = dir.join(LEDGER_REL_PATH);
        let _ = symlink(&real, &link);

        let loaded = load_ledger(&dir);
        assert!(
            loaded
                .get("entries")
                .and_then(|e| e.get_u64("arxiv-listing::test"))
                .is_none(),
            "expected symlinked ledger to be ignored"
        );
        let write_res = record_ledger_consultation(&dir, "arxiv-listing", "test");
        let _ = fs::remove_dir_all(&dir);
        assert!(
            write_res.is_err(),
            "expected symlinked ledger destination to fail closed"
        );
    }
}
