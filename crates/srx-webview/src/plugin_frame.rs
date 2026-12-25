//! Isolated optional third-party plugin `ui://` frame mount policy (`v0.2.0`, `FF-095`).

use crate::types::WebviewError;
use serde::{Deserialize, Serialize};
use srx_kit::MAX_WIDGET_FRAME_BYTES;
use srx_proto::TrustRank;

/// Strict iframe `sandbox` attribute applied to third-party plugin `ui://` frames.
pub const PLUGIN_UI_IFRAME_SANDBOX: &str = "allow-scripts";

/// Strict default CSP applied to third-party plugin `ui://` frames.
pub const PLUGIN_UI_FRAME_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src data:; connect-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

/// Hard maximum byte length for a plugin `ui://` widget URI.
pub const MAX_PLUGIN_UI_URI_BYTES: usize = 256;

/// Hard maximum byte length for a plugin `ui://` widget title.
pub const MAX_PLUGIN_UI_TITLE_BYTES: usize = 128;

const MAX_PLUGIN_UI_PATH_SEGMENTS: usize = 8;

/// Mount request metadata for an optional third-party plugin `ui://` frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginUiFrameSpec {
    pub plugin_id: String,
    pub widget_uri: String,
    pub title: String,
    pub max_payload_bytes: usize,
    pub plugin_active: bool,
    pub plugin_revoked: bool,
    pub trust_rank: TrustRank,
}

/// Fail-closed mount grant issued for a validated plugin `ui://` frame.
///
/// Password-vault autofill and downloads are unconditionally disabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginUiFrameGrant {
    pub plugin_id: String,
    pub widget_uri: String,
    pub title: String,
    pub sandbox_attr: String,
    pub csp_header: String,
    pub allow_vault_autofill: bool,
    pub allow_downloads: bool,
    pub max_payload_bytes: usize,
}

fn is_windows_reserved_device_segment(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg);
    matches!(
        stem,
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

fn validate_plugin_id_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn validate_plugin_id(plugin_id: &str) -> Result<(), WebviewError> {
    if plugin_id.is_empty() || plugin_id.len() > 128 {
        return Err(WebviewError::PluginFrameDenied(
            "plugin_id must be 1..=128 bytes".to_owned(),
        ));
    }
    if plugin_id
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(WebviewError::PluginFrameDenied(
            "plugin_id contains control or invisible characters".to_owned(),
        ));
    }
    let Some((ns, name)) = plugin_id.split_once('/') else {
        return Err(WebviewError::PluginFrameDenied(
            "plugin_id must use <namespace>/<name> format".to_owned(),
        ));
    };
    if name.contains('/') || !validate_plugin_id_segment(ns) || !validate_plugin_id_segment(name) {
        return Err(WebviewError::PluginFrameDenied(
            "plugin_id segments must contain only lowercase [a-z0-9_-]".to_owned(),
        ));
    }
    Ok(())
}

fn validate_plugin_ui_uri(plugin_id: &str, uri: &str) -> Result<(), WebviewError> {
    if uri.len() > MAX_PLUGIN_UI_URI_BYTES {
        return Err(WebviewError::PluginFrameDenied(
            "widget_uri exceeds 256 bytes".to_owned(),
        ));
    }
    let Some(rest) = uri.strip_prefix("ui://") else {
        return Err(WebviewError::PluginFrameDenied(
            "widget_uri must use the ui:// scheme".to_owned(),
        ));
    };
    if rest.is_empty() {
        return Err(WebviewError::PluginFrameDenied(
            "widget_uri path must be non-empty".to_owned(),
        ));
    }
    if !uri.is_ascii()
        || uri
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c) || c.is_whitespace())
        || uri
            .bytes()
            .any(|b| matches!(b, b'\\' | b'?' | b'#' | b'@' | b'%'))
        || rest.contains(':')
    {
        return Err(WebviewError::PluginFrameDenied(
            "widget_uri contains forbidden characters".to_owned(),
        ));
    }
    // Enforce cross-plugin origin binding: ui://<plugin_id> or ui://<plugin_id>/...
    let owned = rest == plugin_id
        || rest
            .strip_prefix(plugin_id)
            .is_some_and(|tail| tail.starts_with('/'));
    if !owned {
        return Err(WebviewError::PluginFrameDenied(
            "widget_uri must stay scoped to plugin_id origin".to_owned(),
        ));
    }
    let segments: Vec<&str> = rest.split('/').collect();
    if segments.len() > MAX_PLUGIN_UI_PATH_SEGMENTS {
        return Err(WebviewError::PluginFrameDenied(format!(
            "widget_uri exceeds {MAX_PLUGIN_UI_PATH_SEGMENTS} path segments"
        )));
    }
    for seg in segments {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.contains("..")
            || seg.starts_with('.')
            || seg.ends_with('.')
            || is_windows_reserved_device_segment(seg)
            || !seg.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
        {
            return Err(WebviewError::PluginFrameDenied(
                "widget_uri contains empty, traversal, or disallowed path segment".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validates an optional third-party plugin `ui://` mount under strict iframe isolation.
pub fn validate_plugin_ui_frame_mount(
    spec: &PluginUiFrameSpec,
) -> Result<PluginUiFrameGrant, WebviewError> {
    if spec.plugin_revoked {
        return Err(WebviewError::PluginFrameDenied(
            "revoked plugin cannot mount ui:// frames".to_owned(),
        ));
    }
    if !spec.plugin_active {
        return Err(WebviewError::PluginFrameDenied(
            "inactive plugin cannot mount ui:// frames".to_owned(),
        ));
    }
    if spec.trust_rank < TrustRank::VerifiedArtifact {
        return Err(WebviewError::PluginFrameDenied(
            "plugin trust_rank must be at least VerifiedArtifact to mount ui:// frames".to_owned(),
        ));
    }
    validate_plugin_id(&spec.plugin_id)?;
    validate_plugin_ui_uri(&spec.plugin_id, &spec.widget_uri)?;
    if spec.title.trim().is_empty()
        || spec.title.len() > MAX_PLUGIN_UI_TITLE_BYTES
        || spec
            .title
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(WebviewError::PluginFrameDenied(
            "title is empty, oversized, or contains unsafe characters".to_owned(),
        ));
    }
    if spec.max_payload_bytes == 0 || spec.max_payload_bytes > MAX_WIDGET_FRAME_BYTES {
        return Err(WebviewError::PluginFrameDenied(format!(
            "max_payload_bytes must be in 1..={MAX_WIDGET_FRAME_BYTES}"
        )));
    }
    Ok(PluginUiFrameGrant {
        plugin_id: spec.plugin_id.clone(),
        widget_uri: spec.widget_uri.clone(),
        title: spec.title.clone(),
        sandbox_attr: PLUGIN_UI_IFRAME_SANDBOX.to_owned(),
        csp_header: PLUGIN_UI_FRAME_CSP.to_owned(),
        allow_vault_autofill: false,
        allow_downloads: false,
        max_payload_bytes: spec.max_payload_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_spec() -> PluginUiFrameSpec {
        PluginUiFrameSpec {
            plugin_id: "acme/widget".to_owned(),
            widget_uri: "ui://acme/widget/panel".to_owned(),
            title: "Acme Widget".to_owned(),
            max_payload_bytes: 16 * 1024,
            plugin_active: true,
            plugin_revoked: false,
            trust_rank: TrustRank::VerifiedArtifact,
        }
    }

    #[test]
    fn grants_strictly_isolated_ui_frame_without_vault_or_downloads() -> Result<(), WebviewError> {
        let grant = validate_plugin_ui_frame_mount(&valid_spec())?;
        assert_eq!(grant.sandbox_attr, "allow-scripts");
        assert_eq!(grant.csp_header, PLUGIN_UI_FRAME_CSP);
        assert!(!grant.allow_vault_autofill);
        assert!(!grant.allow_downloads);
        assert!(!grant.sandbox_attr.contains("allow-same-origin"));
        Ok(())
    }

    #[test]
    fn rejects_revoked_inactive_bad_schemes_traversal_bidi_and_oversize() {
        let mut revoked = valid_spec();
        revoked.plugin_revoked = true;
        assert!(matches!(
            validate_plugin_ui_frame_mount(&revoked),
            Err(WebviewError::PluginFrameDenied(_))
        ));

        let mut inactive = valid_spec();
        inactive.plugin_active = false;
        assert!(matches!(
            validate_plugin_ui_frame_mount(&inactive),
            Err(WebviewError::PluginFrameDenied(_))
        ));

        for bad_uri in [
            "https://evil.example/widget",
            "javascript:alert(1)",
            "data:text/html,<script>1</script>",
            "ui://acme/../secret",
            "ui://acme/%2e%2e/secret",
            "ui://acme//double",
            "ui://acme/widget?q=1",
            "ui://acme/widget/a..b",
            "ui://acme/widget/con",
            "ui://acme/widget/nul.html",
            "ui://acme/widget/com1",
        ] {
            let mut s = valid_spec();
            s.widget_uri = bad_uri.to_owned();
            assert!(
                matches!(
                    validate_plugin_ui_frame_mount(&s),
                    Err(WebviewError::PluginFrameDenied(_))
                ),
                "expected rejection for '{bad_uri}'"
            );
        }

        let mut bidi_title = valid_spec();
        bidi_title.title = "Widget\u{202E}ok".to_owned();
        assert!(matches!(
            validate_plugin_ui_frame_mount(&bidi_title),
            Err(WebviewError::PluginFrameDenied(_))
        ));

        let mut oversize = valid_spec();
        oversize.max_payload_bytes = MAX_WIDGET_FRAME_BYTES + 1;
        assert!(matches!(
            validate_plugin_ui_frame_mount(&oversize),
            Err(WebviewError::PluginFrameDenied(_))
        ));
    }

    #[test]
    fn enforces_origin_binding_trust_rank_floor_and_strict_segments() {
        // Exact root URI and OperatorSigned rank succeed.
        let mut root = valid_spec();
        root.widget_uri = "ui://acme/widget".to_owned();
        root.trust_rank = TrustRank::OperatorSigned;
        assert!(validate_plugin_ui_frame_mount(&root).is_ok());

        // Cross-plugin hijack and prefix trick denied.
        for bad_uri in [
            "ui://other/widget/panel",
            "ui://acme/widget2/panel",
            "ui://acme/widget/p%20a",
            "ui://acme/widget/p%3fq=1",
            "ui://acme/widget/a:b",
            "ui://acme/widget/trail.",
            "ui://acme/widget/\u{0430}b",
            "ui://acme/widget/s1/s2/s3/s4/s5/s6/s7",
        ] {
            let mut s = valid_spec();
            s.widget_uri = bad_uri.to_owned();
            assert!(
                validate_plugin_ui_frame_mount(&s).is_err(),
                "expected denial for '{bad_uri}'"
            );
        }

        let mut hijack = valid_spec();
        hijack.plugin_id = "evil/app".to_owned();
        assert!(validate_plugin_ui_frame_mount(&hijack).is_err());

        for rank in [
            TrustRank::UntrustedExternal,
            TrustRank::RepoUnverified,
            TrustRank::ToolOutput,
        ] {
            let mut s = valid_spec();
            s.trust_rank = rank;
            assert!(
                validate_plugin_ui_frame_mount(&s).is_err(),
                "expected denial for rank {rank:?}"
            );
        }
    }
}
