//! Plugin lifecycle FSM, crash quarantine, subset renewal, mirror rewrite, and runtime flags (`ADR-0015`).

use crate::KernelError;
use serde::{Deserialize, Serialize};
use srx_proto::{ActionRisk, PluginLifecycleState};
use std::collections::{BTreeMap, BTreeSet};

/// Eviction priority rank for idle plugins (evicted before `srx-index` rank `1`).
pub const PLUGIN_EVICTION_RANK: u8 = 0;
/// Fault count within [`PLUGIN_CRASH_WINDOW_NS`] that quarantines a plugin bundle.
pub const PLUGIN_CRASH_QUARANTINE_LIMIT: u32 = 5;
/// Sliding fault window for plugin quarantine (`60 s`).
pub const PLUGIN_CRASH_WINDOW_NS: i64 = 60_000_000_000;
/// Hard timeout to terminate a revoked plugin (`1 s`).
pub const PLUGIN_CRL_KILL_TIMEOUT_MS: u64 = 1_000;
/// Graceful drain deadline when disabling an active plugin (`5 s`).
pub const PLUGIN_DRAIN_TIMEOUT_MS: u64 = 5_000;
/// Idle RSS cap for dormant or inactive plugins (`0 B`).
pub const PLUGIN_IDLE_RSS_CAP_BYTES: u64 = 0;
/// Per-plugin RSS cap for active stdio `MCP` processes (`128 MiB`).
pub const PLUGIN_MCP_RSS_CAP_BYTES: u64 = 128 * 1024 * 1024;
/// Aggregate active plugin RSS cap (`512 MiB`).
pub const PLUGIN_AGGREGATE_RSS_CAP_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum inline `Zone 0` plugin skill stubs.
pub const PLUGIN_SKILL_ZONE0_MAX_STUBS: usize = 8;
/// Maximum total tokens across all inline `Zone 0` plugin skill stubs.
pub const PLUGIN_SKILL_ZONE0_MAX_TOKENS: usize = 600;
const MAX_PLUGIN_URL_BYTES: usize = 2_048;
const MAX_PLUGIN_MIRRORS: usize = 64;
const MAX_PLUGIN_FAULT_REASON_BYTES: usize = 512;

/// Validated plugin lifecycle state transition rules (`design/plugins.md` Section 5).
pub fn validate_plugin_transition(
    from: PluginLifecycleState,
    to: PluginLifecycleState,
) -> Result<(), KernelError> {
    use PluginLifecycleState as S;
    let allowed = matches!(
        (from, to),
        (S::Staged, S::Verified | S::Purged)
            | (
                S::Verified,
                S::Dormant | S::PendingApproval | S::Active | S::Revoked
            )
            | (
                S::Dormant,
                S::PendingApproval | S::Revoked | S::Uninstalling
            )
            | (S::PendingApproval, S::Active | S::Disabled | S::Revoked)
            | (
                S::Active,
                S::Draining | S::Staged | S::Quarantined | S::Revoked
            )
            | (S::Draining, S::Disabled | S::Revoked)
            | (
                S::Quarantined,
                S::Active | S::Disabled | S::Uninstalling | S::Revoked
            )
            | (S::Disabled, S::Active | S::Uninstalling | S::Revoked)
            | (S::Revoked, S::Uninstalling | S::Revoked)
            | (S::Uninstalling, S::Purged)
    );
    if allowed {
        Ok(())
    } else {
        Err(KernelError::PolicyDenied(format!(
            "invalid plugin lifecycle transition {} -> {}",
            from.as_str(),
            to.as_str()
        )))
    }
}

/// Sliding-window fault tracker keyed by `(plugin_id, bundle_cas_digest)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginFaultRecord {
    pub plugin_id: String,
    pub bundle_cas_digest: String,
    pub crash_count: u32,
    pub window_start_ns: i64,
    pub last_fault_ns: i64,
    pub quarantined_ns: Option<i64>,
    pub last_reason: Option<String>,
}

/// Records one plugin fault in a sliding `60 s` window.
///
/// Returns `true` when this fault triggers quarantine (`>= 5` faults within `60 s`).
pub fn apply_plugin_fault(rec: &mut PluginFaultRecord, now_ns: i64, reason: &str) -> bool {
    let within_window =
        rec.crash_count > 0 && now_ns.saturating_sub(rec.window_start_ns) < PLUGIN_CRASH_WINDOW_NS;
    if within_window {
        rec.crash_count = rec.crash_count.saturating_add(1);
    } else {
        rec.crash_count = 1;
        rec.window_start_ns = now_ns;
    }
    rec.last_fault_ns = now_ns;
    let mut sanitized = String::new();
    let mut chars = reason.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for nc in chars.by_ref() {
                        if nc == '\x07' || nc == '\u{009C}' || (prev_esc && nc == '\\') {
                            break;
                        }
                        prev_esc = nc == '\x1b';
                    }
                }
                _ => {}
            }
            continue;
        }
        if ch == '\u{009B}' {
            for nc in chars.by_ref() {
                if ('@'..='~').contains(&nc) {
                    break;
                }
            }
            continue;
        }
        if matches!(
            ch,
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
        ) {
            let mut prev_esc = false;
            for nc in chars.by_ref() {
                if nc == '\x07' || nc == '\u{009C}' || (prev_esc && nc == '\\') {
                    break;
                }
                prev_esc = nc == '\x1b';
            }
            continue;
        }
        let mapped = match ch {
            '\r' | '\n' | '\t' | '\u{2028}' | '\u{2029}' => ' ',
            c if c.is_control() || crate::is_invisible_format(c) => continue,
            c => c,
        };
        if sanitized.len().saturating_add(mapped.len_utf8()) > MAX_PLUGIN_FAULT_REASON_BYTES {
            break;
        }
        sanitized.push(mapped);
    }
    rec.last_reason = Some(sanitized);
    if rec.crash_count >= PLUGIN_CRASH_QUARANTINE_LIMIT {
        rec.quarantined_ns = Some(now_ns);
        true
    } else {
        false
    }
}

/// Checks whether a signed plugin update can renew automatically without re-prompting.
///
/// Requires `new_caps ⊆ approved_caps` and `max_risk <= ActionRisk::LocalReversible`.
pub fn can_auto_renew_plugin_update(
    approved_caps: &[String],
    new_caps: &[String],
    max_risk: ActionRisk,
) -> bool {
    if max_risk > ActionRisk::LocalReversible || new_caps.len() > 256 {
        return false;
    }
    let approved: BTreeSet<&str> = approved_caps.iter().map(String::as_str).collect();
    new_caps.iter().all(|cap| {
        !cap.is_empty()
            && cap.len() <= 128
            && cap.trim() == cap
            && !cap.contains('*')
            && !cap
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crate::is_invisible_format(c))
            && approved.contains(cap.as_str())
    })
}

/// Applies longest-prefix URL rewriting from `UserGlobal`/`OrgMdm` `[plugins.mirrors]`.
///
/// Rejects control/bidi characters and non-`https://` / non-`file://` schemes.
pub fn resolve_plugin_mirror_url(
    source_url: &str,
    mirrors: &BTreeMap<String, String>,
) -> Result<String, KernelError> {
    if mirrors.len() > MAX_PLUGIN_MIRRORS {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "plugin mirror count exceeds limit {MAX_PLUGIN_MIRRORS}"
        )));
    }
    validate_plugin_url(source_url, "source_url")?;
    let mut best: Option<(&str, &str)> = None;
    for (prefix, target) in mirrors {
        validate_plugin_url(prefix, "mirror prefix")?;
        validate_plugin_url(target, "mirror target")?;
        if source_url.starts_with(prefix.as_str()) {
            let rest = &source_url[prefix.len()..];
            let on_boundary = rest.is_empty()
                || prefix.ends_with('/')
                || rest.starts_with('/')
                || rest.starts_with('?')
                || rest.starts_with('#');
            if !on_boundary {
                continue;
            }
            let replace = match best {
                Some((prev_prefix, _)) => prefix.len() > prev_prefix.len(),
                None => true,
            };
            if replace {
                best = Some((prefix.as_str(), target.as_str()));
            }
        }
    }
    let resolved = match best {
        Some((prefix, target)) => {
            let suffix = &source_url[prefix.len()..];
            let mut out = String::with_capacity(target.len() + suffix.len());
            out.push_str(target);
            out.push_str(suffix);
            out
        }
        None => source_url.to_owned(),
    };
    validate_plugin_url(&resolved, "resolved mirror URL")?;
    Ok(resolved)
}

fn is_valid_mirror_host(authority: &str) -> bool {
    let host = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty()
                || port_str.contains(':')
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return false;
            }
            let Ok(port) = port_str.parse::<u16>() else {
                return false;
            };
            if port == 0 {
                return false;
            }
            h
        }
        None => authority,
    };
    if host.is_empty()
        || host.len() > 253
        || !host.contains('.')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    let Some(tld) = lower.rsplit('.').next() else {
        return false;
    };
    if tld.bytes().all(|b| b.is_ascii_digit()) || tld == "localhost" {
        return false;
    }
    host.split('.').all(|label| {
        (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
    })
}

fn validate_plugin_url(url: &str, label: &str) -> Result<(), KernelError> {
    if url.is_empty()
        || url.len() > MAX_PLUGIN_URL_BYTES
        || !url.is_ascii()
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || crate::is_invisible_format(c))
        || url.contains('\\')
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "{label} contains empty, oversized, or forbidden characters"
        )));
    }
    let path_part = if let Some(rest) = url.strip_prefix("https://") {
        let (authority, tail) = match rest.find(['/', '?', '#']) {
            Some(idx) => rest.split_at(idx),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.contains('@') || !is_valid_mirror_host(authority) {
            return Err(KernelError::ConfigWeakenDenied(format!(
                "{label} has invalid host, port, or embedded credentials"
            )));
        }
        tail
    } else if let Some(rest) = url.strip_prefix("file://") {
        if !rest.starts_with('/') {
            return Err(KernelError::ConfigWeakenDenied(format!(
                "{label} file:// URL must be local (file:///...)"
            )));
        }
        rest
    } else {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "{label} must use https:// or file:// scheme"
        )));
    };
    let lower_path = path_part.to_ascii_lowercase();
    if lower_path.contains("%2e")
        || lower_path.contains("%2f")
        || lower_path.contains("%5c")
        || lower_path.contains("%00")
        || lower_path.contains("%252e")
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "{label} must not contain percent-encoded traversal or NUL"
        )));
    }
    if path_part
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .split('/')
        .any(|seg| seg == "..")
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "{label} must not contain '..' path segments"
        )));
    }
    Ok(())
}

/// Process-level runtime plugin flags (`--safe-mode`, `--no-plugins`, manual-only skills).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginRuntimeFlags {
    pub safe_mode: bool,
    pub no_plugins: bool,
    pub plugin_skill_manual_only: bool,
}

impl Default for PluginRuntimeFlags {
    fn default() -> Self {
        Self {
            safe_mode: false,
            no_plugins: false,
            plugin_skill_manual_only: true,
        }
    }
}

impl PluginRuntimeFlags {
    /// Returns `true` when third-party plugins must stay inactive (`ConfigLayer::Cli`).
    pub const fn plugins_disabled(&self) -> bool {
        self.safe_mode || self.no_plugins
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_fsm_allows_valid_edges_and_rejects_invalid_edges() {
        use PluginLifecycleState as S;
        let valid = [
            (S::Staged, S::Verified),
            (S::Staged, S::Purged),
            (S::Verified, S::Dormant),
            (S::Verified, S::PendingApproval),
            (S::Verified, S::Active),
            (S::Verified, S::Revoked),
            (S::Dormant, S::PendingApproval),
            (S::Dormant, S::Revoked),
            (S::Dormant, S::Uninstalling),
            (S::PendingApproval, S::Active),
            (S::PendingApproval, S::Disabled),
            (S::PendingApproval, S::Revoked),
            (S::Active, S::Draining),
            (S::Active, S::Staged),
            (S::Active, S::Quarantined),
            (S::Active, S::Revoked),
            (S::Draining, S::Disabled),
            (S::Draining, S::Revoked),
            (S::Quarantined, S::Active),
            (S::Quarantined, S::Disabled),
            (S::Quarantined, S::Uninstalling),
            (S::Quarantined, S::Revoked),
            (S::Disabled, S::Active),
            (S::Disabled, S::Uninstalling),
            (S::Disabled, S::Revoked),
            (S::Revoked, S::Uninstalling),
            (S::Revoked, S::Revoked),
            (S::Uninstalling, S::Purged),
        ];
        for (from, to) in valid {
            assert!(
                validate_plugin_transition(from, to).is_ok(),
                "expected valid transition {from:?} -> {to:?}"
            );
        }

        let invalid = [
            (S::Staged, S::Active),
            (S::Dormant, S::Active),
            (S::Revoked, S::Active),
            (S::Purged, S::Active),
            (S::Uninstalling, S::Active),
            (S::Draining, S::Active),
            (S::Disabled, S::Staged),
        ];
        for (from, to) in invalid {
            assert!(
                validate_plugin_transition(from, to).is_err(),
                "expected invalid transition {from:?} -> {to:?}"
            );
        }
    }

    #[test]
    fn fault_window_quarantines_on_fifth_fault_at_59s_not_61s() {
        let mut rec = PluginFaultRecord {
            plugin_id: "acme/lint".to_owned(),
            bundle_cas_digest: "blake3:aa".to_owned(),
            crash_count: 0,
            window_start_ns: 0,
            last_fault_ns: 0,
            quarantined_ns: None,
            last_reason: None,
        };
        let t0 = 1_000_000_000_000i64;
        for step in 0..4 {
            assert!(!apply_plugin_fault(
                &mut rec,
                t0 + step * 1_000_000_000,
                "crash"
            ));
        }
        assert_eq!(rec.crash_count, 4);
        assert!(apply_plugin_fault(&mut rec, t0 + 59_000_000_000, "crash-5"));
        assert!(rec.quarantined_ns.is_some());

        let mut rec_reset = PluginFaultRecord {
            plugin_id: "acme/lint".to_owned(),
            bundle_cas_digest: "blake3:bb".to_owned(),
            crash_count: 0,
            window_start_ns: 0,
            last_fault_ns: 0,
            quarantined_ns: None,
            last_reason: None,
        };
        for step in 0..4 {
            assert!(!apply_plugin_fault(
                &mut rec_reset,
                t0 + step * 1_000_000_000,
                "crash"
            ));
        }
        assert!(!apply_plugin_fault(
            &mut rec_reset,
            t0 + 61_000_000_000,
            "late"
        ));
        assert_eq!(rec_reset.crash_count, 1);
        assert!(rec_reset.quarantined_ns.is_none());
    }

    #[test]
    fn subset_renewal_and_mirror_rewrite() {
        let approved = vec!["fs.read".to_owned(), "mcp.call".to_owned()];
        let same_subset = vec!["fs.read".to_owned()];
        let expanded = vec!["fs.read".to_owned(), "net.egress".to_owned()];
        assert!(can_auto_renew_plugin_update(
            &approved,
            &same_subset,
            ActionRisk::LocalReversible
        ));
        assert!(!can_auto_renew_plugin_update(
            &approved,
            &expanded,
            ActionRisk::ReadOnly
        ));
        assert!(!can_auto_renew_plugin_update(
            &approved,
            &same_subset,
            ActionRisk::LocalStateWrite
        ));

        let mut mirrors = BTreeMap::new();
        mirrors.insert(
            "https://github.com/".to_owned(),
            "https://mirror.corp/gh/".to_owned(),
        );
        mirrors.insert(
            "https://github.com/SharbhDev/".to_owned(),
            "https://mirror.corp/sharbh/".to_owned(),
        );
        assert_eq!(
            resolve_plugin_mirror_url("https://github.com/SharbhDev/hub.git", &mirrors).ok(),
            Some("https://mirror.corp/sharbh/hub.git".to_owned())
        );
        assert!(resolve_plugin_mirror_url("http://insecure.example/a", &mirrors).is_err());
        assert!(resolve_plugin_mirror_url("https://ok.example/\u{202E}bad", &mirrors).is_err());

        // Boundary matching: non-boundary prefixes must not rewrite.
        let mut boundary_mirrors = BTreeMap::new();
        boundary_mirrors.insert(
            "https://github.com".to_owned(),
            "https://mirror.corp/gh".to_owned(),
        );
        boundary_mirrors.insert(
            "https://github.com/SharbhDev".to_owned(),
            "https://mirror.corp/sharbh".to_owned(),
        );
        assert_eq!(
            resolve_plugin_mirror_url("https://github.com.evil.org/repo", &boundary_mirrors).ok(),
            Some("https://github.com.evil.org/repo".to_owned())
        );
        assert_eq!(
            resolve_plugin_mirror_url("https://github.com/SharbhDev-evil/repo", &boundary_mirrors)
                .ok(),
            Some("https://mirror.corp/gh/SharbhDev-evil/repo".to_owned())
        );

        // Userinfo, backslash, traversal, whitespace, and > 64 mirrors rejected.
        for bad_url in [
            "https://user@github.com/org/repo",
            "https://github.com/org\\repo",
            "https://github.com/org/../secret",
            "https://github.com/org repo",
        ] {
            assert!(resolve_plugin_mirror_url(bad_url, &mirrors).is_err());
        }
        let too_many: BTreeMap<String, String> = (0..65)
            .map(|i| {
                (
                    format!("https://m{i}.example/"),
                    format!("https://t{i}.example/"),
                )
            })
            .collect();
        assert!(resolve_plugin_mirror_url("https://ok.example/a", &too_many).is_err());

        // Capability hygiene rejects wildcards, empty, and BiDi even if approved.
        let bad_approved = vec!["*".to_owned(), String::new(), "fs.read\u{202E}".to_owned()];
        for bad in &bad_approved {
            assert!(!can_auto_renew_plugin_update(
                &bad_approved,
                std::slice::from_ref(bad),
                ActionRisk::ReadOnly
            ));
        }

        // Fault reason sanitization & length cap.
        let mut rec = PluginFaultRecord {
            plugin_id: "acme/lint".to_owned(),
            bundle_cas_digest: "blake3:cc".to_owned(),
            crash_count: 0,
            window_start_ns: 0,
            last_fault_ns: 0,
            quarantined_ns: None,
            last_reason: None,
        };
        let noisy = format!("boom\x1b\u{202E}{}", "a".repeat(700));
        let _ = apply_plugin_fault(&mut rec, 1_000, &noisy);
        let stored = rec.last_reason.unwrap_or_default();
        assert!(!stored.contains('\x1b') && !stored.contains('\u{202E}'));
        assert!(stored.len() <= MAX_PLUGIN_FAULT_REASON_BYTES);
    }

    #[test]
    fn fault_strips_ansi_payloads_and_mirror_blocks_encoded_traversal_ssrf_and_remote_file() {
        let mut rec = PluginFaultRecord {
            plugin_id: "acme/lint".to_owned(),
            bundle_cas_digest: "blake3:dd".to_owned(),
            crash_count: 0,
            window_start_ns: 0,
            last_fault_ns: 0,
            quarantined_ns: None,
            last_reason: None,
        };
        let _ = apply_plugin_fault(
            &mut rec,
            1_000,
            "err \x1b[31mred\x1b]0;pwn\x07\u{009B}32mok",
        );
        let stored = rec.last_reason.unwrap_or_default();
        assert_eq!(stored, "err redok");

        let mirrors = BTreeMap::new();
        for bad in [
            "https://github.com/org/%2e%2e/secret",
            "https://169.254.169.254/latest/meta-data",
            "https://127.0.0.1/repo",
            "https://github.com:0/repo",
            "file://evil.example/share/plugin.wasm",
        ] {
            assert!(
                resolve_plugin_mirror_url(bad, &mirrors).is_err(),
                "expected reject for {bad}"
            );
        }
        assert!(resolve_plugin_mirror_url("file:///opt/sharbh/mirror/", &mirrors).is_ok());

        let padded = vec![" fs.read ".to_owned()];
        assert!(!can_auto_renew_plugin_update(
            &padded,
            &padded,
            ActionRisk::ReadOnly
        ));
    }
}
