//! Pi Roam RBAC, elevation, A2A, DNS-rebinding host validation, and secret scrubbing.

use crate::secrets::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{
    MAX_ROAM_HANDOFF_BYTES, ROAM_MANIFEST_MAX_BYTES, ROAM_PLUGIN_DESC_MAX, ROAM_PLUGIN_NAME_MAX,
    ROAM_PLUGIN_TITLE_MAX, ROAM_PLUGIN_VERSION_MAX, RoamPluginDevicePolicyDto,
    RoamPluginManifestDto, RoamPluginRowDto, RoamPluginSourceKind, RoamPluginVerdict, RoamRole,
    RoamThingTick, is_bidi_override, is_invisible_format,
};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Policy error returned by Pi Roam validation and authorization checks.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RoamPolicyError {
    #[error("invalid Roam input: {0}")]
    InvalidInput(String),
    #[error("Roam action denied: {0}")]
    Denied(String),
}

/// Maps the 4 active [`RoamRole`] rungs onto granular [`RoamThingTick`] capabilities.
pub const fn roam_role_allows_tick(role: RoamRole, tick: RoamThingTick) -> bool {
    match role {
        RoamRole::None => false,
        RoamRole::Viewer => matches!(tick, RoamThingTick::Read),
        RoamRole::Participant => matches!(
            tick,
            RoamThingTick::Read | RoamThingTick::Use | RoamThingTick::Send
        ),
        RoamRole::Editor => matches!(
            tick,
            RoamThingTick::Read
                | RoamThingTick::Write
                | RoamThingTick::Use
                | RoamThingTick::Work
                | RoamThingTick::Send
                | RoamThingTick::Spawn
        ),
        RoamRole::Admin => true,
    }
}

/// Validates an RFC 1123 hostname (optional `:port`) for the DNS-rebinding `Host` allowlist.
///
/// Rejects wildcards, schemes, paths, whitespace, control characters, and invisible/BiDi chars.
pub fn validate_public_host_entry(raw: &str) -> Result<String, RoamPolicyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 259 {
        return Err(RoamPolicyError::InvalidInput(
            "public host entry length out of bounds (1..=259)".to_owned(),
        ));
    }
    if trimmed.chars().any(|c| {
        c.is_control() || c.is_whitespace() || is_bidi_override(c) || is_invisible_format(c)
    }) {
        return Err(RoamPolicyError::InvalidInput(
            "public host entry contains forbidden control or whitespace characters".to_owned(),
        ));
    }
    if trimmed.contains('*')
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
    {
        return Err(RoamPolicyError::InvalidInput(
            "public host entry must be a bare host or host:port without scheme, wildcard, or path"
                .to_owned(),
        ));
    }
    let (host, port_opt) = match trimmed.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, Some(p)),
        _ => (trimmed, None),
    };
    if let Some(p) = port_opt {
        let port = p
            .parse::<u16>()
            .map_err(|_| RoamPolicyError::InvalidInput("public host port is invalid".to_owned()))?;
        if port == 0 {
            return Err(RoamPolicyError::InvalidInput(
                "public host port must be in 1..=65535".to_owned(),
            ));
        }
    }
    if host.is_empty() || host.len() > 253 {
        return Err(RoamPolicyError::InvalidInput(
            "public hostname length out of bounds (1..=253)".to_owned(),
        ));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(RoamPolicyError::InvalidInput(
                "public hostname contains invalid label length".to_owned(),
            ));
        }
        let bytes = label.as_bytes();
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return Err(RoamPolicyError::InvalidInput(
                "public hostname label must not start or end with '-'".to_owned(),
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(RoamPolicyError::InvalidInput(
                "public hostname must contain only ASCII alphanumeric or '-' characters".to_owned(),
            ));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Checks whether an incoming HTTP `Host` header is allowed (loopback or allowlisted public host).
pub fn is_roam_host_allowed(host_header: &str, allowlist: &[String]) -> bool {
    if host_header
        .chars()
        .any(|c| c.is_control() || is_bidi_override(c) || is_invisible_format(c))
    {
        return false;
    }
    let candidate = host_header.trim().to_ascii_lowercase();
    if candidate.is_empty() || candidate.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let bare = if candidate.starts_with('[') {
        let Some(end) = candidate.find(']') else {
            return false;
        };
        let host_part = &candidate[..=end];
        let rest = &candidate[end + 1..];
        if rest.is_empty() {
            host_part
        } else if let Some(port_str) = rest.strip_prefix(':') {
            if port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || !port_str.parse::<u16>().is_ok_and(|p| p > 0)
            {
                return false;
            }
            host_part
        } else {
            return false;
        }
    } else if candidate == "::1" {
        return true;
    } else if let Some((h, p)) = candidate.rsplit_once(':') {
        if h.is_empty()
            || h.contains(':')
            || p.is_empty()
            || !p.bytes().all(|b| b.is_ascii_digit())
            || !p.parse::<u16>().is_ok_and(|port| port > 0)
        {
            return false;
        }
        h
    } else {
        candidate.as_str()
    };
    if bare == "localhost" || bare == "127.0.0.1" || bare == "[::1]" {
        return true;
    }
    allowlist.iter().any(|entry| {
        let norm = entry.trim().to_ascii_lowercase();
        !norm.is_empty() && (norm == candidate || norm == bare)
    })
}

/// Enforces fail-closed human consent for `Admin` elevation; agents and `TvKiosk` never self-elevate.
pub fn check_roam_elevation(
    target_role: RoamRole,
    has_human_approval_receipt: bool,
    is_tv_kiosk: bool,
) -> Result<(), RoamPolicyError> {
    if is_tv_kiosk {
        return Err(RoamPolicyError::Denied(
            "TV kiosk read-only surface cannot modify Roam roles".to_owned(),
        ));
    }
    if target_role == RoamRole::Admin && !has_human_approval_receipt {
        return Err(RoamPolicyError::Denied(
            "Admin elevation requires an explicit human ApprovalReceipt".to_owned(),
        ));
    }
    Ok(())
}

/// Enforces Place-scoped Agent-to-Agent (`A2A`) dispatch rules.
pub fn check_roam_a2a_dispatch(
    place_a2a_enabled: bool,
    sender_role: RoamRole,
    trusted_place: bool,
) -> Result<(), RoamPolicyError> {
    if !trusted_place {
        return Err(RoamPolicyError::Denied(
            "A2A dispatch is blocked inside untrusted places".to_owned(),
        ));
    }
    if !place_a2a_enabled {
        return Err(RoamPolicyError::Denied(
            "A2A dispatch is disabled for this place".to_owned(),
        ));
    }
    if !roam_role_allows_tick(sender_role, RoamThingTick::Send) {
        return Err(RoamPolicyError::Denied(
            "sender role lacks Send permission for A2A dispatch".to_owned(),
        ));
    }
    Ok(())
}

/// Scrubs secrets from Roam search text or `Handoff` summaries via [`LinearSecretMatcher`].
///
/// Returns `(scrubbed_text, redacted)`.
pub fn scrub_roam_text(raw: &str) -> (String, bool) {
    let matcher = LinearSecretMatcher::new();
    let (redacted_text, count) = matcher.redact(raw);
    (redacted_text, count > 0)
}

/// Validates and scrubs a transcript-preserving `Handoff` summary (`<= 100,000` bytes).
pub fn sanitize_roam_handoff(summary: &str) -> Result<(String, bool), RoamPolicyError> {
    if summary.len() > MAX_ROAM_HANDOFF_BYTES {
        return Err(RoamPolicyError::InvalidInput(format!(
            "handoff summary exceeds {MAX_ROAM_HANDOFF_BYTES} bytes"
        )));
    }
    Ok(scrub_roam_text(summary))
}

/// Validates a dot-separated kebab-case Roam plugin name (`[a-z0-9]+(-[a-z0-9]+)*`).
///
/// Reserves `srx.*`, `sharbh.*`, `pi.*`, and `earendil.*` strictly for built-in plugins.
pub fn validate_roam_plugin_name(name: &str, is_builtin: bool) -> Result<(), RoamPolicyError> {
    if name.is_empty() || name.len() > ROAM_PLUGIN_NAME_MAX {
        return Err(RoamPolicyError::InvalidInput(format!(
            "plugin name length must be 1..={ROAM_PLUGIN_NAME_MAX}"
        )));
    }
    if name.contains('_') || name.contains("--") {
        return Err(RoamPolicyError::InvalidInput(
            "plugin name must use kebab-case without '_' or '--'".to_owned(),
        ));
    }
    let parts: Vec<&str> = name.split('.').collect();
    if parts.is_empty() {
        return Err(RoamPolicyError::InvalidInput(
            "plugin name must not be empty".to_owned(),
        ));
    }
    for part in &parts {
        if part.is_empty() || part.starts_with('-') || part.ends_with('-') {
            return Err(RoamPolicyError::InvalidInput(
                "plugin name segments must be non-empty kebab-case".to_owned(),
            ));
        }
        if !part
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(RoamPolicyError::InvalidInput(
                "plugin name segments must contain only [a-z0-9-]".to_owned(),
            ));
        }
    }
    if !is_builtin && matches!(parts[0], "srx" | "sharbh" | "pi" | "earendil") {
        return Err(RoamPolicyError::Denied(format!(
            "plugin namespace '{}' is reserved for built-in plugins",
            parts[0]
        )));
    }
    Ok(())
}

/// Validates a plain-JSON `plugin.json` manifest strictly against `MANIFEST_BOUNDS` without
/// running any plugin code. Returns `(manifest, unknown_field_warnings)`.
pub fn validate_roam_plugin_manifest(
    raw_bytes: &[u8],
    is_builtin: bool,
    policy: &RoamPluginDevicePolicyDto,
) -> Result<(RoamPluginManifestDto, Vec<String>), RoamPolicyError> {
    if raw_bytes.len() > ROAM_MANIFEST_MAX_BYTES {
        return Err(RoamPolicyError::InvalidInput(format!(
            "plugin.json exceeds {ROAM_MANIFEST_MAX_BYTES} bytes"
        )));
    }
    let val: serde_json::Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| RoamPolicyError::InvalidInput(format!("invalid plugin.json: {e}")))?;
    let obj = val.as_object().ok_or_else(|| {
        RoamPolicyError::InvalidInput("plugin.json must be a JSON object".to_owned())
    })?;
    let known = [
        "$schema",
        "name",
        "version",
        "title",
        "description",
        "icon",
        "requires",
        "default",
    ];
    let mut warnings = Vec::new();
    for key in obj.keys() {
        if !known.contains(&key.as_str()) {
            warnings.push(format!("unknown manifest field '{key}'"));
        }
    }
    let manifest: RoamPluginManifestDto = serde_json::from_value(val)
        .map_err(|e| RoamPolicyError::InvalidInput(format!("invalid manifest fields: {e}")))?;
    validate_roam_plugin_name(&manifest.name, is_builtin)?;
    if policy.denied_plugins.iter().any(|d| d == &manifest.name) {
        return Err(RoamPolicyError::Denied(format!(
            "plugin '{}' is denied by device policy",
            manifest.name
        )));
    }
    match (is_builtin, manifest.version.as_deref()) {
        (true, Some(_)) => {
            return Err(RoamPolicyError::InvalidInput(
                "built-in plugin manifests must omit version".to_owned(),
            ));
        }
        (false, None) => {
            return Err(RoamPolicyError::InvalidInput(
                "third-party plugin manifests require version".to_owned(),
            ));
        }
        (false, Some(v)) if v.trim().is_empty() || v.len() > ROAM_PLUGIN_VERSION_MAX => {
            return Err(RoamPolicyError::InvalidInput(format!(
                "plugin version length must be 1..={ROAM_PLUGIN_VERSION_MAX}"
            )));
        }
        _ => {}
    }
    if manifest.title.trim().is_empty() || manifest.title.len() > ROAM_PLUGIN_TITLE_MAX {
        return Err(RoamPolicyError::InvalidInput(format!(
            "plugin title length must be 1..={ROAM_PLUGIN_TITLE_MAX}"
        )));
    }
    if manifest.description.trim().is_empty() || manifest.description.len() > ROAM_PLUGIN_DESC_MAX {
        return Err(RoamPolicyError::InvalidInput(format!(
            "plugin description length must be 1..={ROAM_PLUGIN_DESC_MAX}"
        )));
    }
    if !matches!(manifest.default.as_str(), "on" | "off") {
        return Err(RoamPolicyError::InvalidInput(
            "plugin default must be 'on' or 'off'".to_owned(),
        ));
    }
    let mut seen_req = BTreeSet::new();
    for dep in &manifest.requires {
        validate_roam_plugin_name(dep, true)?;
        if dep == &manifest.name {
            return Err(RoamPolicyError::InvalidInput(
                "plugin cannot require itself".to_owned(),
            ));
        }
        if !seen_req.insert(dep.clone()) {
            return Err(RoamPolicyError::InvalidInput(format!(
                "duplicate requires entry '{dep}'"
            )));
        }
    }
    Ok((manifest, warnings))
}

/// Resolves plugin discovery collisions (`plugins.md`):
/// - `InstanceFolder` cleanly shadows `SharedFolder` (`Shadowed`).
/// - Duplicate names across sibling sources refuse ALL colliding candidates fail-closed (`Refused`).
pub fn resolve_roam_plugin_discovery(
    candidates: &[(RoamPluginSourceKind, String, RoamPluginManifestDto)],
) -> Vec<RoamPluginRowDto> {
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (idx, (_, _, m)) in candidates.iter().enumerate() {
        by_name.entry(m.name.as_str()).or_default().push(idx);
    }
    let mut out = Vec::with_capacity(candidates.len());
    for (idx, (source, path, m)) in candidates.iter().enumerate() {
        let peers = by_name
            .get(m.name.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let has_instance = peers
            .iter()
            .any(|&i| candidates[i].0 == RoamPluginSourceKind::InstanceFolder);
        let (verdict, reason) = if peers.len() <= 1 {
            let v = if m.default == "off" {
                RoamPluginVerdict::Off
            } else {
                RoamPluginVerdict::Active
            };
            (v, None)
        } else if *source == RoamPluginSourceKind::SharedFolder && has_instance {
            (
                RoamPluginVerdict::Shadowed,
                Some("shadowed by instance plugin folder".to_owned()),
            )
        } else {
            let active_non_shared: usize = peers
                .iter()
                .filter(|&&i| {
                    !(candidates[i].0 == RoamPluginSourceKind::SharedFolder && has_instance)
                })
                .count();
            if active_non_shared > 1 {
                (
                    RoamPluginVerdict::Refused,
                    Some("duplicate plugin name across sibling sources".to_owned()),
                )
            } else if m.default == "off" {
                (RoamPluginVerdict::Off, None)
            } else {
                (RoamPluginVerdict::Active, None)
            }
        };
        out.push(RoamPluginRowDto {
            name: m.name.clone(),
            title: m.title.clone(),
            description: m.description.clone(),
            version: m.version.clone(),
            source: *source,
            path: path.clone(),
            required: *source == RoamPluginSourceKind::DevicePolicy,
            enabled: verdict == RoamPluginVerdict::Active,
            verdict,
            requires: m.requires.clone(),
            warnings: Vec::new(),
            reason,
        });
        let _ = idx;
    }
    out
}

/// Enforces `requires` dependency invariants across discovered Roam plugins:
/// - Any `Active` plugin participating in a dependency cycle is marked `Refused`.
/// - Any `Active` plugin whose required dependency is missing or not `Active` is marked `Refused`
///   via a bounded fixed-point pass so transitive breakage cascades deterministically.
pub fn enforce_roam_plugin_dependencies(plugins: &mut [RoamPluginRowDto]) {
    let mut active_by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, p) in plugins.iter().enumerate() {
        if p.verdict == RoamPluginVerdict::Active {
            active_by_name.entry(p.name.clone()).or_default().push(idx);
        }
    }

    // Detect cycles among currently Active plugins using DFS coloring.
    fn dfs_cycle(
        idx: usize,
        plugins: &[RoamPluginRowDto],
        active_by_name: &BTreeMap<String, Vec<usize>>,
        visiting: &mut BTreeSet<usize>,
        visited: &mut BTreeSet<usize>,
        cycled: &mut BTreeMap<usize, String>,
    ) {
        if visited.contains(&idx) || plugins[idx].verdict != RoamPluginVerdict::Active {
            return;
        }
        visiting.insert(idx);
        for dep in &plugins[idx].requires {
            if let Some(targets) = active_by_name.get(dep) {
                for &t in targets {
                    if visiting.contains(&t) {
                        cycled.entry(idx).or_insert_with(|| dep.clone());
                        cycled.entry(t).or_insert_with(|| plugins[idx].name.clone());
                    } else if !visited.contains(&t) {
                        dfs_cycle(t, plugins, active_by_name, visiting, visited, cycled);
                        if cycled.contains_key(&t) && visiting.contains(&idx) {
                            cycled.entry(idx).or_insert_with(|| dep.clone());
                        }
                    }
                }
            }
        }
        visiting.remove(&idx);
        visited.insert(idx);
    }

    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut cycled = BTreeMap::new();
    for idx in 0..plugins.len() {
        if plugins[idx].verdict == RoamPluginVerdict::Active && !visited.contains(&idx) {
            dfs_cycle(
                idx,
                plugins,
                &active_by_name,
                &mut visiting,
                &mut visited,
                &mut cycled,
            );
        }
    }
    for (idx, dep) in cycled {
        plugins[idx].verdict = RoamPluginVerdict::Refused;
        plugins[idx].enabled = false;
        plugins[idx].reason = Some(format!("dependency cycle involving '{dep}'"));
    }

    // Bounded fixed-point pass refusing Active plugins with missing or inactive dependencies.
    for _ in 0..=plugins.len() {
        let active_names: BTreeSet<String> = plugins
            .iter()
            .filter(|p| p.verdict == RoamPluginVerdict::Active)
            .map(|p| p.name.clone())
            .collect();
        let mut changed = false;
        for p in plugins.iter_mut() {
            if p.verdict != RoamPluginVerdict::Active {
                continue;
            }
            if let Some(missing) = p.requires.iter().find(|dep| !active_names.contains(*dep)) {
                p.verdict = RoamPluginVerdict::Refused;
                p.enabled = false;
                p.reason = Some(format!("missing or inactive dependency '{missing}'"));
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

#[cfg(test)]
mod roam_policy_tests {
    use super::*;

    #[test]
    fn role_matrix_elevation_host_guard_and_scrub() {
        assert!(roam_role_allows_tick(RoamRole::Viewer, RoamThingTick::Read));
        assert!(!roam_role_allows_tick(
            RoamRole::Viewer,
            RoamThingTick::Send
        ));
        assert!(roam_role_allows_tick(
            RoamRole::Participant,
            RoamThingTick::Send
        ));
        assert!(!roam_role_allows_tick(
            RoamRole::Participant,
            RoamThingTick::Write
        ));
        assert!(roam_role_allows_tick(
            RoamRole::Editor,
            RoamThingTick::Spawn
        ));
        assert!(!roam_role_allows_tick(
            RoamRole::Editor,
            RoamThingTick::Admin
        ));
        assert!(roam_role_allows_tick(RoamRole::Admin, RoamThingTick::Admin));

        assert!(check_roam_elevation(RoamRole::Admin, false, false).is_err());
        assert!(check_roam_elevation(RoamRole::Admin, true, false).is_ok());
        assert!(check_roam_elevation(RoamRole::Viewer, true, true).is_err());

        assert!(check_roam_a2a_dispatch(false, RoamRole::Admin, true).is_err());
        assert!(check_roam_a2a_dispatch(true, RoamRole::Viewer, true).is_err());
        assert!(check_roam_a2a_dispatch(true, RoamRole::Editor, false).is_err());
        assert!(check_roam_a2a_dispatch(true, RoamRole::Editor, true).is_ok());

        assert_eq!(
            validate_public_host_entry("Roam.Example.COM:8443")
                .unwrap_or_else(|e| panic!("valid host entry: {e}")),
            "roam.example.com:8443"
        );
        assert!(validate_public_host_entry("*.example.com").is_err());
        assert!(validate_public_host_entry("https://roam.example.com").is_err());
        assert!(validate_public_host_entry("roam.example.com/path").is_err());
        assert!(is_roam_host_allowed("127.0.0.1:3773", &[]));
        assert!(!is_roam_host_allowed("evil.attacker", &[]));
        assert!(is_roam_host_allowed(
            "roam.example.com:8443",
            &["roam.example.com".to_owned()]
        ));

        let token = "sk-1234567890abcdefghijklmnop1234";
        let (scrubbed, redacted) = scrub_roam_text(&format!("token {token}"));
        assert!(redacted, "scrub_roam_text must flag the sk- token");
        assert!(
            !scrubbed.contains(token),
            "token survived scrub: {scrubbed}"
        );
        assert!(
            scrubbed.contains("[REDACTED:SRX]"),
            "marker missing: {scrubbed}"
        );
        assert!(sanitize_roam_handoff(&"a".repeat(MAX_ROAM_HANDOFF_BYTES + 1)).is_err());
    }

    #[test]
    fn plugin_manifest_bounds_namespaces_and_shadowing() {
        let policy = RoamPluginDevicePolicyDto::default();
        assert!(validate_roam_plugin_name("acme.polls", false).is_ok());
        assert!(validate_roam_plugin_name("acme_polls", false).is_err());
        assert!(validate_roam_plugin_name("acme--polls", false).is_err());
        assert!(validate_roam_plugin_name("pi.polls", false).is_err());
        assert!(validate_roam_plugin_name("srx.auth", true).is_ok());

        let valid = br#"{"name":"acme.polls","version":"1.0.0","title":"Polls","description":"Run polls in chat.","extra":1}"#;
        let (m, warns) = validate_roam_plugin_manifest(valid, false, &policy)
            .unwrap_or_else(|e| panic!("valid plugin manifest: {e}"));
        assert_eq!(m.name, "acme.polls");
        assert_eq!(warns.len(), 1);

        assert!(
            validate_roam_plugin_manifest(&vec![b' '; ROAM_MANIFEST_MAX_BYTES + 1], false, &policy)
                .is_err()
        );
        let no_ver = br#"{"name":"acme.polls","title":"Polls","description":"Missing version."}"#;
        assert!(validate_roam_plugin_manifest(no_ver, false, &policy).is_err());
        let builtin_ver =
            br#"{"name":"srx.polls","version":"1.0.0","title":"Polls","description":"Bad."}"#;
        assert!(validate_roam_plugin_manifest(builtin_ver, true, &policy).is_err());

        let rows = resolve_roam_plugin_discovery(&[
            (
                RoamPluginSourceKind::InstanceFolder,
                "inst/polls".to_owned(),
                m.clone(),
            ),
            (
                RoamPluginSourceKind::SharedFolder,
                "shared/polls".to_owned(),
                m.clone(),
            ),
        ]);
        assert_eq!(rows[0].verdict, RoamPluginVerdict::Active);
        assert_eq!(rows[1].verdict, RoamPluginVerdict::Shadowed);

        let dup_rows = resolve_roam_plugin_discovery(&[
            (
                RoamPluginSourceKind::OwnerSource,
                "a/polls".to_owned(),
                m.clone(),
            ),
            (RoamPluginSourceKind::OwnerSource, "b/polls".to_owned(), m),
        ]);
        assert_eq!(dup_rows[0].verdict, RoamPluginVerdict::Refused);
        assert_eq!(dup_rows[1].verdict, RoamPluginVerdict::Refused);
    }

    #[test]
    fn enforce_plugin_dependencies_refuses_missing_inactive_and_cycles() {
        let row = |name: &str, verdict: RoamPluginVerdict, requires: &[&str]| RoamPluginRowDto {
            name: name.to_owned(),
            title: name.to_owned(),
            description: "test".to_owned(),
            version: Some("1.0.0".to_owned()),
            source: RoamPluginSourceKind::InstanceFolder,
            path: format!("inst/{name}"),
            required: false,
            enabled: verdict == RoamPluginVerdict::Active,
            verdict,
            requires: requires.iter().map(|s| (*s).to_owned()).collect(),
            warnings: Vec::new(),
            reason: None,
        };
        let mut list = vec![
            row("a", RoamPluginVerdict::Off, &[]),
            row("b", RoamPluginVerdict::Active, &["a"]),
            row("c", RoamPluginVerdict::Active, &["b"]),
            row("m", RoamPluginVerdict::Active, &["does.not.exist"]),
            row("x", RoamPluginVerdict::Active, &["y"]),
            row("y", RoamPluginVerdict::Active, &["x"]),
            row("ok", RoamPluginVerdict::Active, &[]),
        ];
        enforce_roam_plugin_dependencies(&mut list);
        assert_eq!(list[0].verdict, RoamPluginVerdict::Off);
        assert_eq!(list[1].verdict, RoamPluginVerdict::Refused);
        assert!(!list[1].enabled);
        assert_eq!(list[2].verdict, RoamPluginVerdict::Refused);
        assert!(list[2].reason.as_deref().unwrap_or("").contains("'b'"));
        assert_eq!(list[3].verdict, RoamPluginVerdict::Refused);
        assert!(
            list[3]
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("does.not.exist")
        );
        assert_eq!(list[4].verdict, RoamPluginVerdict::Refused);
        assert!(list[4].reason.as_deref().unwrap_or("").contains("cycle"));
        assert_eq!(list[5].verdict, RoamPluginVerdict::Refused);
        assert!(list[5].reason.as_deref().unwrap_or("").contains("cycle"));
        assert_eq!(list[6].verdict, RoamPluginVerdict::Active);
    }

    #[test]
    fn is_roam_host_allowed_rejects_malformed_ports_and_invisible_chars() {
        let allowlist = vec![
            "roam.example.com".to_owned(),
            "scoped.example.com:8443".to_owned(),
        ];
        for allowed in [
            "localhost",
            "localhost:3773",
            "127.0.0.1:8080",
            "[::1]",
            "[::1]:3773",
            "::1",
            "roam.example.com:443",
            "scoped.example.com:8443",
        ] {
            assert!(
                is_roam_host_allowed(allowed, &allowlist),
                "expected allowed host: {allowed:?}"
            );
        }
        for rejected in [
            "",
            "localhost:",
            "localhost:0",
            "127.0.0.1:99999",
            "localhost:+3773",
            "localhost:abc",
            "[::1]:",
            "[::1]:0",
            "roam.example.com:",
            "scoped.example.com:9999",
            "localhost\u{200B}",
            "localhost\r\n",
            "local host",
            ":3773",
        ] {
            assert!(
                !is_roam_host_allowed(rejected, &allowlist),
                "expected rejected host: {rejected:?}"
            );
        }
    }

    #[test]
    fn validate_plugin_manifest_rejects_self_dependency() {
        let raw = r#"{"name":"acme.polls","version":"1.0.0","title":"Polls","description":"Run polls","default":"on","requires":["acme.polls"]}"#;
        let policy = RoamPluginDevicePolicyDto::default();
        match validate_roam_plugin_manifest(raw.as_bytes(), false, &policy) {
            Err(RoamPolicyError::InvalidInput(msg)) => {
                assert!(msg.contains("itself"), "got: {msg}");
            }
            other => panic!("expected InvalidInput, got: {other:?}"),
        }
    }
}
