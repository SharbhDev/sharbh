//! Zero-JS strict-CSP SSR supervision view for verified execution (`ADR-0038`).
//!
//! Emits zero `<script>`, zero inline `style=`, zero cookies, and zero Web Storage.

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

/// Read-only view model rendered by [`render_frontier_page`].
pub struct FrontierViewModel<'a> {
    pub session_hex: &'a str,
    pub branch_hex: &'a str,
    pub replay_turns: &'a [serde_json::Value],
    pub outbox_entries: &'a [serde_json::Value],
    pub local_rules: &'a [serde_json::Value],
    pub status_message: Option<&'a str>,
    pub error_message: Option<&'a str>,
    pub daemon_connected: bool,
    pub session_token: Option<&'a str>,
}

/// Renders `GET /frontier` and `POST /frontier` as strict zero-JS HTML compatible with `DOCUMENT_CSP`.
pub fn render_frontier_page(vm: &FrontierViewModel<'_>) -> String {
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
    body.push_str("<h1>Frontier Verified Execution</h1>");
    body.push_str("<div class=\"vp-meta-row\">");
    body.push_str(daemon_badge);
    body.push_str(auth_badge);
    body.push_str("<span class=\"badge\">0 B JS</span>");
    body.push_str("<span class=\"badge\">form-action &#x27;self&#x27;</span>");
    body.push_str("<span class=\"badge\">Operator RBAC</span>");
    body.push_str("<span class=\"badge\">Fail-Closed</span>");
    body.push_str("</div>");
    body.push_str(
        "<p class=\"muted\"><strong>Posture (ADR-0038):</strong> Zero-JS replay tape inspection, \
shadow outbox triage, and local AST rule promotion with Operator RBAC.</p>",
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

    let esc_session = esc(vm.session_hex);
    let esc_branch = esc(vm.branch_hex);

    body.push_str("<section class=\"card card-spacer\">");
    body.push_str("<h2>Replay Tape (v2)</h2>");
    if vm.replay_turns.is_empty() {
        body.push_str("<p class=\"muted\">No replay turns loaded.</p>");
    } else {
        body.push_str("<div class=\"srx-table-wrap\"><table class=\"srx-table\"><thead><tr><th>turn_seq</th><th>exec_mode</th></tr></thead><tbody>");
        for turn in vm.replay_turns {
            let seq = turn["turn_seq"].as_u64().unwrap_or(0);
            let mode = turn["exec_mode"].as_str().unwrap_or("unknown");
            body.push_str(&format!("<tr><td>{seq}</td><td>{}</td></tr>", esc(mode)));
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str("</section>");

    body.push_str("<section class=\"card card-spacer\">");
    body.push_str("<h2>Shadow Outbox</h2>");
    if vm.outbox_entries.is_empty() {
        body.push_str("<p class=\"muted\">No shadow outbox entries loaded.</p>");
    } else {
        body.push_str(
            "<div class=\"srx-table-wrap\"><table class=\"srx-table\"><thead><tr><th>tool_name</th><th>state</th>\
<th>readOnlyHint ignored</th></tr></thead><tbody>",
        );
        for entry in vm.outbox_entries {
            let tool = entry["tool_name"].as_str().unwrap_or("unknown");
            let state = entry["state"].as_str().unwrap_or("unknown");
            let ignored = entry["mcp_read_only_hint_ignored"]
                .as_bool()
                .unwrap_or(true);
            body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{ignored}</td></tr>",
                esc(tool),
                esc(state)
            ));
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str(&format!(
        "<form class=\"card-spacer\" method=\"post\" action=\"/frontier/outbox/discard\">{token_input}\
<div class=\"row\">\
<div><label class=\"field-lbl\" for=\"fr-ob-sid\">Session ID</label>\
<input id=\"fr-ob-sid\" type=\"text\" name=\"session_id\" value=\"{esc_session}\" placeholder=\"32 hex chars\" required></div>\
<div><label class=\"field-lbl\" for=\"fr-ob-bid\">Keep Branch ID</label>\
<input id=\"fr-ob-bid\" type=\"text\" name=\"keep_branch_id\" value=\"{esc_branch}\" placeholder=\"32 hex chars\" required></div>\
</div>\
<div class=\"btn-row\"><button class=\"btn btn-danger\" type=\"submit\">Discard Sibling Outboxes</button></div></form>"
    ));
    body.push_str("</section>");

    body.push_str("<section class=\"card card-spacer\">");
    body.push_str("<h2>Local AST Rules</h2>");
    if vm.local_rules.is_empty() {
        body.push_str("<p class=\"muted\">No local AST rules loaded.</p>");
    } else {
        body.push_str(
            "<div class=\"srx-table-wrap\"><table class=\"srx-table\"><thead><tr><th>rule_id</th><th>state</th><th>trust_rank</th></tr></thead><tbody>",
        );
        for rule in vm.local_rules {
            let id = rule["rule_id"].as_str().unwrap_or("unknown");
            let state = rule["state"].as_str().unwrap_or("unknown");
            let rank = rule["trust_rank"].as_str().unwrap_or("unknown");
            body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(id),
                esc(state),
                esc(rank)
            ));
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str("<div class=\"vp-controls\">");
    body.push_str(&format!(
        "<form class=\"vp-ctrl-form\" method=\"post\" action=\"/frontier/rules/promote\">\
<h3>Promote Rule</h3>{token_input}\
<label class=\"field-lbl\" for=\"fr-pr-rid\">Rule ID</label>\
<input id=\"fr-pr-rid\" type=\"text\" name=\"rule_id\" placeholder=\"rule-id\" required>\
<label class=\"field-lbl\" for=\"fr-pr-det\">Detector ID</label>\
<input id=\"fr-pr-det\" type=\"text\" name=\"detector_id\" placeholder=\"detector-id\" required>\
<label class=\"field-lbl\" for=\"fr-pr-clean\">Clean digest</label>\
<input id=\"fr-pr-clean\" type=\"text\" name=\"clean_control_digest\" placeholder=\"64 hex chars\" required>\
<label class=\"field-lbl\" for=\"fr-pr-plant\">Planted digest</label>\
<input id=\"fr-pr-plant\" type=\"text\" name=\"planted_positive_digest\" placeholder=\"64 hex chars\" required>\
<div class=\"check-row\">\
<label><input type=\"checkbox\" name=\"clean_control_ok\" value=\"1\"> Clean control OK</label>\
<label><input type=\"checkbox\" name=\"planted_positive_ok\" value=\"1\"> Planted positive OK</label>\
<label><input type=\"checkbox\" name=\"bucket_deterministic\" value=\"1\"> Deterministic bucket</label>\
</div>\
<div class=\"btn-row\"><button class=\"btn btn-primary\" type=\"submit\">Promote Rule</button></div></form>"
    ));
    body.push_str(&format!(
        "<form class=\"vp-ctrl-form\" method=\"post\" action=\"/frontier/rules/quarantine\">\
<h3>Quarantine Rule</h3>{token_input}\
<label class=\"field-lbl\" for=\"fr-qr-rid\">Rule ID</label>\
<input id=\"fr-qr-rid\" type=\"text\" name=\"rule_id\" placeholder=\"rule-id\" required>\
<div class=\"btn-row\"><button class=\"btn btn-danger\" type=\"submit\">Quarantine Rule</button></div></form>"
    ));
    body.push_str("</div></section>");

    let supervision_nav = crate::ui::render_operator_supervision_nav(&token_input);

    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Frontier · Sharbh</title>\
<link rel=\"stylesheet\" href=\"/assets/app.css\">\
<link rel=\"stylesheet\" href=\"/assets/theme/sharbh/dark/std.css\">\
</head>\
<body>\
<header class=\"site-header\"><div class=\"header-inner\">\
<a class=\"brand\" href=\"/\"><span class=\"brand-mark\">SR</span>SHARBH WEB <span class=\"badge badge-ok\">ADR-0038</span></a>\
<nav class=\"nav-primary\" aria-label=\"Frontier navigation\">\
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
    fn renders_zero_js_frontier_page_with_escaping_and_forms() {
        let turns = vec![serde_json::json!({
            "turn_seq": 3,
            "exec_mode": "stub_replayed"
        })];
        let entries = vec![serde_json::json!({
            "tool_name": "gh<script>alert(1)</script>\u{202E}\u{E0041}\u{00AD}",
            "state": "trapped",
            "mcp_read_only_hint_ignored": true
        })];
        let rules = vec![serde_json::json!({
            "rule_id": "no-unwrap",
            "state": "draft",
            "trust_rank": "verified_artifact"
        })];
        let html = render_frontier_page(&FrontierViewModel {
            session_hex: "11111111111111111111111111111111",
            branch_hex: "22222222222222222222222222222222",
            replay_turns: &turns,
            outbox_entries: &entries,
            local_rules: &rules,
            status_message: Some("ok <b>done</b>"),
            error_message: Some("err\u{202E}\"'"),
            daemon_connected: true,
            session_token: None,
        });
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("style="));
        assert!(!html.contains('\u{202E}'));
        assert!(!html.contains('\u{E0041}'));
        assert!(!html.contains('\u{00AD}'));
        assert!(html.contains("href=\"/assets/app.css\""));
        assert!(html.contains("href=\"/assets/theme/sharbh/dark/std.css\""));
        assert!(!html.contains("name=\"session_token\""));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("stub_replayed"));
        assert!(html.contains("trapped"));
        assert!(html.contains("no-unwrap"));
        for action in [
            "action=\"/frontier/outbox/discard\"",
            "action=\"/frontier/rules/promote\"",
            "action=\"/frontier/rules/quarantine\"",
        ] {
            assert!(html.contains(action), "missing {action}");
        }
    }

    #[test]
    fn renders_session_token_across_frontier_forms_when_operator_active() {
        let html = render_frontier_page(&FrontierViewModel {
            session_hex: "",
            branch_hex: "",
            replay_turns: &[],
            outbox_entries: &[],
            local_rules: &[],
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
        // 3 action forms + 10 header nav forms
        assert_eq!(html.matches(needle).count(), 13);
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
}
