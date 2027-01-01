//! Zero-JS strict-CSP SSR supervision view for multi-principal Team Spaces (`ADR-0036`).
//!
//! Emits zero `<script>`, zero inline `style=`, zero cookies, and zero Web Storage.

use crate::security::PendingApprovalEdit;
use srx_proto::{SpaceDagSyncResp, SpaceSummaryDto};

fn esc(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if (ch.is_control() && ch != '\n')
            || srx_proto::is_invisible_format(ch)
            || srx_proto::is_bidi_override(ch)
        {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn pct_encode_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) fn validate_space_id(space_id: &str) -> Result<(), crate::error::WebError> {
    if space_id.is_empty()
        || space_id.len() > 64
        || space_id.chars().any(|c| {
            c.is_control() || srx_proto::is_invisible_format(c) || srx_proto::is_bidi_override(c)
        })
    {
        return Err(crate::error::WebError::BadRequest(
            "space_id must be 1..=64 ASCII bytes matching [a-z0-9][a-z0-9_-]*.".to_owned(),
        ));
    }
    let bytes = space_id.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(crate::error::WebError::BadRequest(
            "space_id must be 1..=64 ASCII bytes matching [a-z0-9][a-z0-9_-]*.".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn map_spaces_status_code(code: &str) -> Option<&'static str> {
    match code {
        "created" => Some("Team Space created."),
        "role_granted" => Some("Team Space role granted."),
        "member_removed" => Some("Team Space member removed and epoch rotated."),
        "epoch_rotated" => Some("Team Space encryption epoch rotated."),
        "edit_confirmed" => Some("Edited approval confirmed."),
        _ => None,
    }
}

/// Read-only view model rendered by [`render_spaces_page`].
pub struct SpacesSupervisionViewModel<'a> {
    pub spaces: &'a [SpaceSummaryDto],
    pub selected_space: Option<&'a str>,
    pub sync_snapshot: Option<&'a SpaceDagSyncResp>,
    pub pending_edit: Option<&'a PendingApprovalEdit>,
    pub status_message: Option<&'a str>,
    pub error_message: Option<&'a str>,
    pub daemon_connected: bool,
    pub session_token: Option<&'a str>,
}

/// Renders `GET /spaces` and `POST /spaces` as strict zero-JS HTML compatible with `DOCUMENT_CSP`.
pub fn render_spaces_page(vm: &SpacesSupervisionViewModel<'_>) -> String {
    let token_input = vm
        .session_token
        .filter(|t| !t.is_empty())
        .map(|t| {
            format!(
                "<input type=\"hidden\" name=\"session_token\" value=\"{}\">",
                esc(t)
            )
        })
        .unwrap_or_default();
    let has_operator = !token_input.is_empty();

    let daemon_badge = if vm.daemon_connected {
        "<span class=\"badge badge-ok\">Daemon: connected</span>"
    } else {
        "<span class=\"badge badge-warn\">Daemon: disconnected</span>"
    };
    let auth_badge = if has_operator {
        "<span class=\"badge badge-ok\">Operator session active</span>"
    } else {
        "<span class=\"badge\">Read-only session</span>"
    };

    let mut body = String::new();
    body.push_str("<section class=\"card\">");
    body.push_str("<h1>Team Spaces Supervision</h1>");
    body.push_str("<div class=\"vp-meta-row\">");
    body.push_str(daemon_badge);
    body.push_str(auth_badge);
    body.push_str("<span class=\"badge\">0 B JS</span>");
    body.push_str("<span class=\"badge\">form-action &#x27;self&#x27;</span>");
    body.push_str("<span class=\"badge\">Single-Use CAS</span>");
    body.push_str("<span class=\"badge\">Zero-Echo Secret Block (422)</span>");
    body.push_str("<span class=\"badge\">Epoch Rotate On Remove</span>");
    body.push_str("<span class=\"badge\">TvKiosk Denied</span>");
    body.push_str("</div>");
    body.push_str(
        "<p class=\"muted\"><strong>Posture (ADR-0036):</strong> Zero-JS multi-principal Team Spaces \
supervision with signed DAG ops, single-use CAS approvals, and Operator RBAC.</p>",
    );
    if let Some(msg) = vm.status_message {
        body.push_str("<div class=\"alert alert-ok\" role=\"status\"><strong>Status:</strong> ");
        body.push_str(&esc(msg));
        body.push_str("</div>");
    }
    if let Some(err) = vm.error_message {
        body.push_str("<div class=\"alert alert-bad\" role=\"alert\"><strong>Error:</strong> ");
        body.push_str(&esc(err));
        body.push_str("</div>");
    }
    body.push_str("</section>");

    body.push_str("<section class=\"card card-spacer\">");
    body.push_str("<h2>Active Spaces</h2>");
    if vm.spaces.is_empty() {
        body.push_str("<p class=\"muted\">No Team Spaces registered.</p>");
    } else {
        body.push_str(
            "<div class=\"srx-table-wrap\"><table class=\"srx-table\"><thead><tr><th>space_id</th><th>epoch</th><th>members</th>\
<th>revoked</th><th>heads</th><th>action</th></tr></thead><tbody>",
        );
        for sp in vm.spaces {
            let action_cell = if has_operator {
                format!(
                    "<form class=\"vp-inline-form\" method=\"post\" action=\"/spaces\">{token_input}\
<input type=\"hidden\" name=\"space\" value=\"{}\">\
<button class=\"btn\" type=\"submit\">Inspect</button></form>",
                    esc(&sp.space_id),
                )
            } else {
                format!(
                    "<a class=\"btn\" href=\"/spaces?space={}\">Inspect</a>",
                    pct_encode_query(&sp.space_id),
                )
            };
            body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{action_cell}</td></tr>",
                esc(&sp.space_id),
                sp.current_epoch,
                sp.member_count,
                sp.revoked_count,
                sp.head_count,
            ));
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str("</section>");

    let selected = vm
        .selected_space
        .or_else(|| vm.spaces.first().map(|s| s.space_id.as_str()))
        .unwrap_or("");
    let esc_selected = esc(selected);

    if let Some(sync) = vm.sync_snapshot {
        body.push_str("<section class=\"card card-spacer\">");
        body.push_str("<h2>DAG Sync Snapshot</h2>");
        body.push_str(&format!(
            "<div class=\"srx-table-wrap\"><table class=\"srx-table\"><tbody>\
<tr><th>space_id</th><td>{}</td></tr>\
<tr><th>current_epoch</th><td>{}</td></tr>\
<tr><th>missing_nodes</th><td>{}</td></tr>\
</tbody></table></div>",
            esc(&sync.space_id),
            sync.current_epoch,
            sync.missing_nodes_json.len(),
        ));
        body.push_str("</section>");
    }

    if let Some(pe) = vm.pending_edit {
        body.push_str("<section class=\"card card-spacer\">");
        body.push_str("<h2>Step 2: Confirm Edited Approval</h2>");
        body.push_str(&format!(
            "<div class=\"srx-table-wrap\"><table class=\"srx-table\"><tbody>\
<tr><th>request_id</th><td>{}</td></tr>\
<tr><th>action_digest_hex</th><td>{}</td></tr>\
<tr><th>edited_patch_sha256_hex</th><td>{}</td></tr>\
<tr><th>requires_step_up</th><td>{}</td></tr>\
</tbody></table></div>",
            esc(&pe.request_id),
            esc(&pe.action_digest_hex),
            esc(&pe.edited_patch_sha256_hex),
            pe.requires_step_up,
        ));
        body.push_str("<pre class=\"code-pre\">");
        body.push_str(&esc(&pe.edited_patch));
        body.push_str("</pre>");
        body.push_str(&format!(
            "<form method=\"post\" action=\"/spaces/edit/confirm\">{token_input}\
<input type=\"hidden\" name=\"space_id\" value=\"{esc_selected}\">\
<input type=\"hidden\" name=\"request_id_hex\" value=\"{}\">\
<input type=\"hidden\" name=\"expected_digest_hex\" value=\"{}\">\
<label class=\"field-lbl\" for=\"sp-step-up\">Step-Up Receipt</label>\
<input id=\"sp-step-up\" type=\"text\" name=\"step_up_receipt_hex\" placeholder=\"optional unless ExternalMutation\">\
<div class=\"btn-row\"><button class=\"btn btn-primary\" type=\"submit\">Confirm Edit</button></div></form>",
            esc(&pe.request_id),
            esc(&pe.edited_patch_sha256_hex),
        ));
        body.push_str("</section>");
    }

    body.push_str("<section class=\"card card-spacer\">");
    body.push_str("<h2>Step 1: Edit Before Approve Preview</h2>");
    body.push_str(&format!(
        "<form method=\"post\" action=\"/spaces/edit/preview\">{token_input}\
<div class=\"row\">\
<div><label class=\"field-lbl\" for=\"sp-prev-sid\">Space ID</label>\
<input id=\"sp-prev-sid\" type=\"text\" name=\"space_id\" value=\"{esc_selected}\" required></div>\
<div><label class=\"field-lbl\" for=\"sp-prev-req\">Request ID (32 hex)</label>\
<input id=\"sp-prev-req\" type=\"text\" name=\"request_id_hex\" required></div>\
<div><label class=\"field-lbl\" for=\"sp-prev-dig\">Action Digest (64 hex)</label>\
<input id=\"sp-prev-dig\" type=\"text\" name=\"action_digest_hex\" required></div>\
<div><label class=\"field-lbl\" for=\"sp-prev-step\">Requires Step-Up</label>\
<select id=\"sp-prev-step\" name=\"requires_step_up\"><option value=\"false\">false</option>\
<option value=\"true\">true</option></select></div>\
</div>\
<label class=\"field-lbl\" for=\"sp-prev-patch\">Edited Patch</label>\
<textarea id=\"sp-prev-patch\" name=\"edited_patch\" required></textarea>\
<div class=\"btn-row\"><button class=\"btn btn-primary\" type=\"submit\">Stage Preview</button></div></form>"
    ));
    body.push_str("</section>");

    body.push_str("<section class=\"card card-spacer\">");
    body.push_str("<h2>Signed DAG Operations</h2>");
    body.push_str("<div class=\"vp-controls\">");
    body.push_str(&format!(
        "<form class=\"vp-ctrl-form\" method=\"post\" action=\"/spaces/create\">\
<h3>Create Space</h3>{token_input}\
<label class=\"field-lbl\" for=\"sp-cr-sid\">Space ID</label>\
<input id=\"sp-cr-sid\" type=\"text\" name=\"space_id\" required>\
<label class=\"field-lbl\" for=\"sp-cr-gen\">Genesis Node JSON</label>\
<input id=\"sp-cr-gen\" type=\"text\" name=\"genesis_node_json\" required>\
<label class=\"field-lbl\" for=\"sp-cr-ep\">Epoch Header JSON</label>\
<input id=\"sp-cr-ep\" type=\"text\" name=\"epoch_header_json\">\
<div class=\"btn-row\"><button class=\"btn btn-primary\" type=\"submit\">Create Space</button></div></form>"
    ));
    body.push_str(&format!(
        "<form class=\"vp-ctrl-form\" method=\"post\" action=\"/spaces/role-grant\">\
<h3>Grant Role</h3>{token_input}\
<label class=\"field-lbl\" for=\"sp-rg-sid\">Space ID</label>\
<input id=\"sp-rg-sid\" type=\"text\" name=\"space_id\" value=\"{esc_selected}\" required>\
<label class=\"field-lbl\" for=\"sp-rg-node\">Node JSON</label>\
<input id=\"sp-rg-node\" type=\"text\" name=\"node_json\" required>\
<div class=\"btn-row\"><button class=\"btn\" type=\"submit\">Grant Role</button></div></form>"
    ));
    body.push_str(&format!(
        "<form class=\"vp-ctrl-form\" method=\"post\" action=\"/spaces/member-remove\">\
<h3>Remove Member</h3>{token_input}\
<label class=\"field-lbl\" for=\"sp-mr-sid\">Space ID</label>\
<input id=\"sp-mr-sid\" type=\"text\" name=\"space_id\" value=\"{esc_selected}\" required>\
<label class=\"field-lbl\" for=\"sp-mr-node\">Node JSON</label>\
<input id=\"sp-mr-node\" type=\"text\" name=\"node_json\" required>\
<label class=\"field-lbl\" for=\"sp-mr-ep\">Epoch Header JSON</label>\
<input id=\"sp-mr-ep\" type=\"text\" name=\"epoch_header_json\">\
<div class=\"btn-row\"><button class=\"btn btn-danger\" type=\"submit\">Remove Member</button></div></form>"
    ));
    body.push_str(&format!(
        "<form class=\"vp-ctrl-form\" method=\"post\" action=\"/spaces/rotate-epoch\">\
<h3>Rotate Epoch</h3>{token_input}\
<label class=\"field-lbl\" for=\"sp-re-sid\">Space ID</label>\
<input id=\"sp-re-sid\" type=\"text\" name=\"space_id\" value=\"{esc_selected}\" required>\
<label class=\"field-lbl\" for=\"sp-re-node\">Node JSON</label>\
<input id=\"sp-re-node\" type=\"text\" name=\"node_json\" required>\
<label class=\"field-lbl\" for=\"sp-re-ep\">Epoch Header JSON</label>\
<input id=\"sp-re-ep\" type=\"text\" name=\"epoch_header_json\">\
<div class=\"btn-row\"><button class=\"btn\" type=\"submit\">Rotate Epoch</button></div></form>"
    ));
    body.push_str("</div></section>");

    let supervision_nav = crate::ui::render_operator_supervision_nav(&token_input);

    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Team Spaces · Sharbh</title>\
<link rel=\"stylesheet\" href=\"/assets/app.css\">\
<link rel=\"stylesheet\" href=\"/assets/theme/sharbh/dark/std.css\">\
</head>\
<body>\
<header class=\"site-header\"><div class=\"header-inner\">\
<a class=\"brand\" href=\"/\"><span class=\"brand-mark\">SR</span>SHARBH WEB <span class=\"badge badge-ok\">ADR-0036</span></a>\
<nav class=\"nav-primary\" aria-label=\"Team Spaces navigation\">\
<a href=\"/\">Workspace</a>\
{supervision_nav}\
</nav>\
</div></header>\
<main class=\"wrap\">{body}</main>\
<footer class=\"footer\">Sharbh Web &middot; Apache-2.0 &middot; 0 Cookies &middot; 0 Web Storage &middot; 0 B JS</footer>\
</body></html>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_zero_js_spaces_page_with_escaping_and_all_forms() {
        let spaces = [SpaceSummaryDto {
            space_id: "team-<script>".to_owned(),
            current_epoch: 3,
            member_count: 4,
            revoked_count: 1,
            head_count: 1,
        }];
        let sync = SpaceDagSyncResp {
            space_id: "team-alpha".to_owned(),
            missing_nodes_json: vec!["{}".to_owned()],
            current_epoch: 3,
            current_epoch_header_json: None,
        };
        let pe = PendingApprovalEdit {
            session_id: "sess-1".to_owned(),
            request_id: "11".repeat(16),
            action_digest_hex: "22".repeat(32),
            edited_patch: "diff --git a/x b/x\u{202E}<b>ok</b>".to_owned(),
            edited_patch_sha256_hex: "33".repeat(32),
            requires_step_up: true,
            expires_ns: 999,
        };
        let html = render_spaces_page(&SpacesSupervisionViewModel {
            spaces: &spaces,
            selected_space: Some("team-alpha"),
            sync_snapshot: Some(&sync),
            pending_edit: Some(&pe),
            status_message: Some("staged"),
            error_message: Some("warn\u{202E}<img src=x>"),
            daemon_connected: true,
            session_token: None,
        });
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("style="));
        assert!(!html.contains('\u{202E}'));
        assert!(html.contains("href=\"/assets/app.css\""));
        assert!(html.contains("href=\"/assets/theme/sharbh/dark/std.css\""));
        assert!(!html.contains("name=\"session_token\""));
        assert!(html.contains("team-&lt;script&gt;"));
        assert!(html.contains("&lt;b&gt;ok&lt;/b&gt;"));
        assert!(html.contains(&format!(
            "name=\"expected_digest_hex\" value=\"{}\"",
            "33".repeat(32)
        )));
        for action in [
            "action=\"/spaces/edit/preview\"",
            "action=\"/spaces/edit/confirm\"",
            "action=\"/spaces/create\"",
            "action=\"/spaces/role-grant\"",
            "action=\"/spaces/member-remove\"",
            "action=\"/spaces/rotate-epoch\"",
        ] {
            assert!(html.contains(action), "missing form action {action}");
        }
    }

    #[test]
    fn renders_session_token_across_spaces_forms_when_operator_active() {
        let spaces = [SpaceSummaryDto {
            space_id: "team-alpha".to_owned(),
            current_epoch: 1,
            member_count: 1,
            revoked_count: 0,
            head_count: 1,
        }];
        let pe = PendingApprovalEdit {
            session_id: "sess-1".to_owned(),
            request_id: "11".repeat(16),
            action_digest_hex: "22".repeat(32),
            edited_patch: "diff".to_owned(),
            edited_patch_sha256_hex: "33".repeat(32),
            requires_step_up: false,
            expires_ns: 999,
        };
        let html = render_spaces_page(&SpacesSupervisionViewModel {
            spaces: &spaces,
            selected_space: Some("team-alpha"),
            sync_snapshot: None,
            pending_edit: Some(&pe),
            status_message: None,
            error_message: None,
            daemon_connected: false,
            session_token: Some("tok-\"op\"&1"),
        });
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("style="));
        assert!(html.contains("href=\"/assets/app.css\""));
        assert!(html.contains("Operator session active"));
        let needle =
            "<input type=\"hidden\" name=\"session_token\" value=\"tok-&quot;op&quot;&amp;1\">";
        // 6 action forms + 10 header nav forms + 1 inspect form
        assert_eq!(html.matches(needle).count(), 17);
        for action in [
            "action=\"/roam\"",
            "action=\"/review\"",
            "action=\"/contracts\"",
            "action=\"/repro\"",
            "action=\"/twin\"",
            "action=\"/speculate\"",
            "action=\"/checkers\"",
        ] {
            assert!(html.contains(action), "missing {action}");
        }
    }

    #[test]
    fn strips_unicode_tags_validates_space_id_and_allowlists_status_codes() {
        let escaped = esc("ok\u{E0041}\u{00AD}\u{3164}\u{202E}!");
        assert_eq!(escaped, "ok!");

        assert!(validate_space_id("team-web_1").is_ok());
        for bad in [
            "",
            "Team-Web",
            "team\r\nweb",
            "team&x=1",
            "../team",
            "team\u{202E}1",
            "-team",
        ] {
            assert!(
                validate_space_id(bad).is_err(),
                "expected rejection for space_id {bad:?}"
            );
        }

        assert_eq!(
            map_spaces_status_code("edit_confirmed"),
            Some("Edited approval confirmed.")
        );
        assert_eq!(map_spaces_status_code("phished message"), None);
    }
}
