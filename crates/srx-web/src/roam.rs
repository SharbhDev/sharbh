//! Zero-JS strict-CSP SSR views for Pi Roam parity (`FF-242`, `FF-248`, `INV-SURF-06`).
//!
//! Emits zero `<script>`, zero inline `style=`, zero cookies, and zero Web Storage.

use srx_kit::ROAM_ONBOARDING_STEPS;

fn esc(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() && ch != '\n' {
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

fn pct_encode_query(raw: &str) -> String {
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

/// Adds a hidden `csrf_token` field to each `POST` form of a rendered Roam page.
///
/// User text is escaped in these pages, so only real forms can match.
pub fn add_csrf_token(html: &str, csrf_token: &str) -> String {
    const FORM_START: &str = "<form method=\"post\"";
    let field = format!(
        "<input type=\"hidden\" name=\"csrf_token\" value=\"{}\">",
        esc(csrf_token)
    );
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(start) = rest.find(FORM_START) {
        let Some(tag_len) = rest[start..].find('>') else {
            break;
        };
        let (tag, tail) = rest.split_at(start + tag_len + 1);
        out.push_str(tag);
        out.push_str(&field);
        rest = tail;
    }
    out.push_str(rest);
    out
}

fn page_shell(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{} · Sharbh Roam</title>\
<link rel=\"stylesheet\" href=\"/assets/app.css\">\
<link rel=\"stylesheet\" href=\"/assets/theme/sharbh/dark/std.css\">\
</head>\
<body>\
<header class=\"site-header\"><div class=\"header-inner\">\
<a class=\"brand\" href=\"/\"><span class=\"brand-mark\">SR</span>SHARBH ROAM <span class=\"badge badge-ok\">0 B JS</span></a>\
<nav class=\"nav-primary\" aria-label=\"Roam navigation\">\
<a href=\"/roam\">Home</a>\
<a href=\"/places\">Places</a>\
<a href=\"/roam/plugins\">Plugins</a>\
<a href=\"/roam/docs\">Docs</a>\
<a href=\"/inbox\">Inbox</a>\
<a href=\"/invites\">Invites</a>\
<a href=\"/steps\">Steps</a>\
<a href=\"/session-info\">Session Info</a>\
<a href=\"/canvas\">Canvas</a>\
<a href=\"/widgets\">Widgets</a>\
<a href=\"/search\">Search</a>\
<a href=\"/\">Settings</a>\
<a href=\"/tv\">TV</a>\
</nav>\
</div></header>\
<main class=\"wrap srx-prose\">{body}</main>\
<footer class=\"footer\">Sharbh Roam &middot; Apache-2.0 &middot; 0 Cookies &middot; 0 Web Storage &middot; 0 B JS</footer>\
</body></html>",
        esc(title)
    )
}

/// Renders `GET /roam` (Home launcher + 12-step **Craft Your Sharbh** onboarding).
pub fn render_roam_home(completed_mask: u32, start_app: &str) -> String {
    let mut steps_html = String::new();
    for (idx, label) in ROAM_ONBOARDING_STEPS.iter().enumerate() {
        let done = (completed_mask & (1u32 << idx)) != 0;
        let mark = if done { "[done]" } else { "[todo]" };
        let btn = if !done {
            format!(
                " <form method=\"post\" action=\"/roam/onboarding/step\">\
<input type=\"hidden\" name=\"step\" value=\"{idx}\">\
<button type=\"submit\">Complete</button></form>"
            )
        } else {
            String::new()
        };
        steps_html.push_str(&format!("<li>{mark} {}. {}{btn}</li>", idx + 1, esc(label)));
    }
    page_shell(
        "Home",
        &format!(
            "<h1>Sharbh Roam Home</h1><p>Start view: <code>{}</code> · Zero-JS strict CSP.</p>\
<section><h2>App Launcher</h2><ul><li><a href=\"/places\">Places &amp; Things</a></li>\
<li><a href=\"/canvas\">Collaborative Canvas</a></li><li><a href=\"/widgets\">Declarative Widgets</a></li>\
<li><a href=\"/inbox\">Unified Request Inbox</a></li></ul></section>\
<section><h2>Craft Your Sharbh (12 Steps)</h2><ol>{steps_html}</ol>\
<form method=\"post\" action=\"/roam/onboarding/step\">\
<input type=\"hidden\" name=\"reset\" value=\"1\">\
<button type=\"submit\">Reset Onboarding</button></form></section>\
<section><h2>Handoff &amp; Reset</h2>\
<form method=\"post\" action=\"/roam/handoff\">\
<label>Session <input name=\"session_id\" value=\"default\" required></label>\
<label>Summary <input name=\"summary\" required></label>\
<button type=\"submit\">Handoff &amp; Reset</button></form></section>",
            esc(start_app)
        ),
    )
}

/// Renders `GET /places` (Places & Things tree, content vs config toggle, Pinned, Archive).
pub fn render_roam_places(show_all_things: bool) -> String {
    let mode_lbl = if show_all_things {
        "All Things (Content + Config)"
    } else {
        "Content First"
    };
    page_shell(
        "Places",
        &format!(
            "<h1>Places &amp; Things</h1><p>View: <strong>{mode_lbl}</strong></p>\
<p><a href=\"/places?all=1\">Show all things</a> | <a href=\"/places?all=0\">Content only</a></p>\
<form method=\"post\" action=\"/places/create\"><label>New Place <input name=\"title\" required></label>\
<button type=\"submit\">Create Place</button></form>\
<section><h2>Global</h2><p>Inherited defaults flow down unless overridden or disabled.</p></section>"
        ),
    )
}

/// Renders `GET /inbox` (Unified Request Inbox: Question, Elevation, MakeThing, SignIn).
pub fn render_roam_inbox(pending_count: usize) -> String {
    page_shell(
        "Inbox",
        &format!(
            "<h1>Unified Request Inbox</h1><p>Pending requests: <strong>{pending_count}</strong></p>\
<p>Agent Admin elevations require explicit human ApprovalReceipt.</p>\
<ul><li>No unverified automatic grants allowed.</li></ul>"
        ),
    )
}

/// Renders `GET /invites` (Scoped invite link builder + 4-rung role matrix).
pub fn render_roam_invites() -> String {
    page_shell(
        "Invites & Roles",
        "<h1>Invites &amp; Roles</h1>\
<p>Roles: <code>Viewer</code> &lt; <code>Participant</code> &lt; <code>Editor</code> &lt; <code>Admin</code> (invite links never grant Admin directly).</p>\
<form method=\"post\" action=\"/invites/create\">\
<label>Role <select name=\"role\"><option>viewer</option><option selected>participant</option><option>editor</option></select></label>\
<label>TTL secs <input name=\"ttl_secs\" type=\"number\" value=\"3600\"></label>\
<label>Max uses <input name=\"max_uses\" type=\"number\" value=\"0\"></label>\
<button type=\"submit\">Create Invite (/r/&lt;slug&gt;)</button></form>",
    )
}

/// Renders `GET /steps` (Agent run Steps timeline).
pub fn render_roam_steps() -> String {
    page_shell(
        "Steps",
        "<h1>Agent Steps Timeline</h1><ol><li>Hydrate Place &amp; inherited Things (done)</li>\
<li>Verify Cedar &amp; 4-rung role ticks (done)</li></ol>",
    )
}

/// Renders `GET /session-info` (6-tab inspector: Overview, Trace, Prompt, Context, Data, Tasks).
pub fn render_roam_session_info() -> String {
    page_shell(
        "Session Info",
        "<h1>Session Info (6 Tabs)</h1>\
<details open><summary>Overview</summary><p>Single-host pure-Rust control plane.</p></details>\
<details><summary>Trace</summary><p>Correlated via EXT_TAG_TRACE_CTX.</p></details>\
<details><summary>Prompt</summary><p>Lean system prompt + active Place instructions.</p></details>\
<details><summary>Context</summary><p>Read-only context summary and pending Inbox count.</p></details>\
<details><summary>Data</summary><p>KERNEL_V12 STRICT SQLite tables.</p></details>\
<details><summary>Tasks</summary><p>No stuck background tasks.</p></details>",
    )
}

/// Renders `GET /canvas` (Collaborative Canvas SVG preview + note-to-agent form).
pub fn render_roam_canvas() -> String {
    page_shell(
        "Canvas",
        "<h1>Collaborative Canvas</h1>\
<svg viewBox=\"0 0 400 180\" role=\"img\" aria-label=\"Shared Canvas\">\
<rect x=\"1\" y=\"1\" width=\"398\" height=\"178\" fill=\"none\" stroke=\"currentColor\"/></svg>\
<form method=\"post\" action=\"/canvas/op\"><label>Note to Agent <input name=\"text\" required></label>\
<button type=\"submit\">Send Snapshot Note</button></form>",
    )
}

/// Renders `GET /widgets` (Declarative zero-JS widgets with explicit download confirmation).
pub fn render_roam_widgets() -> String {
    page_shell(
        "Widgets",
        "<h1>Declarative Widgets (0 B JS)</h1>\
<p>All widgets render as declarative UiSlotTree cards with zero arbitrary iframe JavaScript.</p>\
<p>Downloads require explicit user confirmation.</p>",
    )
}

/// Renders `GET /search` (Cross-session scrubbed committed message search).
pub fn render_roam_search(query: &str) -> String {
    page_shell(
        "Message Search",
        &format!(
            "<h1>Message Search</h1><form method=\"get\" action=\"/search\">\
<label>Query <input name=\"q\" value=\"{}\"></label>\
<label>Place <input name=\"place\" value=\"\"></label><button type=\"submit\">Search</button></form>\
<p>Searches scrubbed committed text without waking idle session workers.</p>",
            esc(query)
        ),
    )
}

/// Renders `GET /roam/plugins` (44 built-in + installed plugins, verdicts, zero-JS toggle forms).
pub fn render_roam_plugins(plugins: &[srx_proto::RoamPluginRowDto], is_operator: bool) -> String {
    let mut rows = String::new();
    for p in plugins {
        let state = format!("{:?}", p.verdict);
        let source = format!("{:?}", p.source);
        let mut notes_parts: Vec<String> = Vec::new();
        if let Some(reason) = p.reason.as_deref().filter(|r| !r.trim().is_empty()) {
            notes_parts.push(esc(reason));
        }
        for w in &p.warnings {
            if !w.trim().is_empty() {
                notes_parts.push(esc(w));
            }
        }
        let notes = if notes_parts.is_empty() {
            "—".to_owned()
        } else {
            notes_parts.join("; ")
        };
        let docs_link = format!(
            "<a href=\"/roam/docs?doc={}\">Docs</a>",
            pct_encode_query(&p.name)
        );
        let action = if is_operator
            && !p.required
            && !matches!(
                p.verdict,
                srx_proto::RoamPluginVerdict::Refused
                    | srx_proto::RoamPluginVerdict::RefusedStillRunning
                    | srx_proto::RoamPluginVerdict::Shadowed
            ) {
            let next_val = if p.enabled { "false" } else { "true" };
            let btn_lbl = if p.enabled { "Disable" } else { "Enable" };
            format!(
                "<form method=\"post\" action=\"/roam/plugins/toggle\">\
<input type=\"hidden\" name=\"name\" value=\"{}\">\
<input type=\"hidden\" name=\"enabled\" value=\"{next_val}\">\
<button type=\"submit\">{btn_lbl}</button></form>",
                esc(&p.name)
            )
        } else if p.required {
            "<span>Required</span>".to_owned()
        } else {
            String::new()
        };
        rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{source}</td><td>{state}</td><td>{}</td><td>{notes}</td><td>{docs_link}</td><td>{action}</td></tr>",
            esc(&p.name),
            esc(&p.title),
            esc(&p.description)
        ));
    }
    let apply_form = if is_operator {
        "<form method=\"post\" action=\"/roam/plugins/apply\"><button type=\"submit\">Apply Plugins</button></form>"
    } else {
        ""
    };
    page_shell(
        "Plugins",
        &format!(
            "<h1>Roam Plugins ({})</h1><p>Manifests are validated without executing plugin code.</p>\
<p><a href=\"/roam/docs?doc=roam.plugins\">Plugins Guide</a></p>{apply_form}\
<table><thead><tr><th>Name</th><th>Title</th><th>Source</th><th>State</th><th>Description</th><th>Notes</th><th>Docs</th><th>Action</th></tr></thead>\
<tbody>{rows}</tbody></table>",
            plugins.len()
        ),
    )
}

/// Renders `GET /places` with live `srxd` places/things data, presence, and inherited Thing resolution.
pub fn render_roam_places_live(
    show_all_things: bool,
    include_archived: bool,
    selected_place: &str,
    places: &[srx_proto::RoamPlaceDto],
    things: &[srx_proto::RoamThingDto],
    presence: &[srx_proto::RoamPresenceDto],
) -> String {
    let mode_lbl = if show_all_things {
        "All Things (Content + Config)"
    } else {
        "Content First"
    };
    let presence_lbl = if presence.is_empty() {
        "0".to_owned()
    } else {
        format!(
            "{} ({})",
            presence.len(),
            presence
                .iter()
                .take(4)
                .map(|m| esc(&m.display_name))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let default_leave_pid = presence
        .first()
        .map(|m| m.principal_id.as_str())
        .unwrap_or("web-user");
    let place_q = pct_encode_query(selected_place);
    let all_param = if show_all_things {
        "&amp;all=1"
    } else {
        "&amp;all=0"
    };
    let arch_param = if include_archived {
        "&amp;archived=1"
    } else {
        ""
    };
    let archive_nav = if include_archived {
        format!("<a href=\"/places?place={place_q}{all_param}\">Hide archived</a>")
    } else {
        format!("<a href=\"/places?place={place_q}{all_param}&amp;archived=1\">Show archived</a>")
    };
    let mut place_options = String::new();
    let mut thing_place_options = String::new();
    for p in places {
        if !p.archived {
            let id_e = esc(&p.place_id);
            let title_e = esc(&p.title);
            let sel = if p.place_id == selected_place {
                " selected"
            } else {
                ""
            };
            place_options.push_str(&format!(
                "<option value=\"{id_e}\">{id_e} — {title_e}</option>"
            ));
            thing_place_options.push_str(&format!(
                "<option value=\"{id_e}\"{sel}>{id_e} — {title_e}</option>"
            ));
        }
    }
    if place_options.is_empty() {
        place_options.push_str("<option value=\"global\">global — Global</option>");
        thing_place_options.push_str("<option value=\"global\" selected>global — Global</option>");
    }
    let mut place_list = String::new();
    for p in places {
        let controls = if p.place_id == "global" {
            " <span>(root)</span>".to_owned()
        } else {
            let restore_val = if p.archived { "true" } else { "false" };
            let archive_lbl = if p.archived { "Restore" } else { "Archive" };
            let id_e = esc(&p.place_id);
            let move_form = if p.archived {
                String::new()
            } else {
                format!(
                    "<form method=\"post\" action=\"/places/move\">\
<input type=\"hidden\" name=\"place_id\" value=\"{id_e}\">\
<label>Parent <select name=\"target_parent_id\">{place_options}</select></label>\
<button type=\"submit\">Move</button>\
<button type=\"submit\" name=\"dry_run\" value=\"1\">Preview Move</button></form>"
                )
            };
            format!(
                " <form method=\"post\" action=\"/places/archive\">\
<input type=\"hidden\" name=\"place_id\" value=\"{id_e}\">\
<input type=\"hidden\" name=\"restore\" value=\"{restore_val}\">\
<button type=\"submit\">{archive_lbl}</button></form>{move_form}"
            )
        };
        let id_q = pct_encode_query(&p.place_id);
        place_list.push_str(&format!(
            "<li><a href=\"/places?place={id_q}{all_param}{arch_param}\"><code>{id}</code></a> — {} {}{controls}</li>",
            esc(&p.title),
            if p.archived { "[archived]" } else { "" },
            id = esc(&p.place_id)
        ));
    }
    if place_list.is_empty() {
        place_list.push_str(&format!(
            "<li><a href=\"/places?place=global{all_param}{arch_param}\"><code>global</code></a> — Global (inherited defaults)</li>"
        ));
    }
    let resolved = srx_kit::roam::resolve_inherited_things(places, things, selected_place);
    let mut thing_list = String::new();
    for rt in &resolved {
        let inherited = rt
            .inherited_from
            .as_deref()
            .map(|pid| format!(" [inherited from {}]", esc(pid)))
            .unwrap_or_default();
        thing_list.push_str(&format!(
            "<li><code>{}</code> [<code>{}</code>] — {} ({:?}, {:?}){inherited}</li>",
            esc(&rt.thing.thing_id),
            esc(&rt.thing.place_id),
            esc(&rt.thing.title),
            rt.thing.kind,
            rt.thing.inherit_mode
        ));
    }
    if thing_list.is_empty() {
        thing_list.push_str("<li>No things in this view.</li>");
    }
    page_shell(
        "Places",
        &format!(
            "<h1>Places &amp; Things</h1><p>View: <strong>{mode_lbl}</strong> · Place: <code>{place_esc}</code> · Presence: {presence_lbl} · {count} effective thing(s)</p>\
<p><a href=\"/places?place={place_q}&amp;all=1{arch_param}\">Show all things</a> | <a href=\"/places?place={place_q}&amp;all=0{arch_param}\">Content only</a> | {archive_nav}</p>\
<section><h2>Create Place</h2>\
<form method=\"post\" action=\"/places/create\"><label>New Place <input name=\"title\" required></label>\
<label>Parent <select name=\"parent_id\">{place_options}</select></label>\
<label>Inheritance <select name=\"inherit_things\"><option value=\"1\" selected>Inherit</option><option value=\"0\">Isolated</option></select></label>\
<button type=\"submit\">Create Place</button></form></section>\
<section><h2>Places</h2><ul>{place_list}</ul></section>\
<section><h2>New Thing</h2>\
<form method=\"post\" action=\"/things/create\">\
<label>Title <input name=\"title\" required></label>\
<label>Place <select name=\"place_id\">{thing_place_options}</select></label>\
<label>Kind <select name=\"kind\">\
<option value=\"document\" selected>Document</option>\
<option value=\"canvas\">Canvas</option>\
<option value=\"widget\">Widget</option>\
<option value=\"instructions\">Instructions</option>\
<option value=\"session_defaults\">SessionDefaults</option>\
<option value=\"coding_tools\">CodingTools</option>\
<option value=\"provider\">Provider</option>\
<option value=\"ssh_host\">SshHost</option>\
<option value=\"mcp_server\">McpServer</option>\
<option value=\"a2a_policy\">A2aPolicy</option>\
</select></label>\
<label>Mode <select name=\"inherit_mode\"><option value=\"override_here\" selected>OverrideHere</option><option value=\"inherit\">Inherit</option><option value=\"disable_here\">DisableHere</option></select></label>\
<button type=\"submit\">Create Thing</button></form></section>\
<section><h2>Check In (Presence)</h2>\
<form method=\"post\" action=\"/presence/join\">\
<label>Display Name <input name=\"display_name\" required></label>\
<label>Role <select name=\"role\"><option value=\"viewer\">viewer</option><option value=\"participant\" selected>participant</option><option value=\"editor\">editor</option></select></label>\
<button type=\"submit\">Check In</button></form>\
<form method=\"post\" action=\"/presence/leave\">\
<label>Principal <input name=\"principal_id\" value=\"{leave_pid}\" required></label>\
<button type=\"submit\">Check Out</button></form>\
<form method=\"post\" action=\"/read-mark\">\
<input type=\"hidden\" name=\"session_id\" value=\"{place_esc}\">\
<input type=\"hidden\" name=\"principal_id\" value=\"web-operator\">\
<button type=\"submit\">Mark Read</button></form></section>\
<section><h2>Effective Things ({count})</h2><ul>{thing_list}</ul></section>",
            leave_pid = esc(default_leave_pid),
            place_esc = esc(selected_place),
            count = resolved.len()
        ),
    )
}

/// Renders `GET /canvas` with live canvas operation history (`0 B JS`).
pub fn render_roam_canvas_live(
    place_id: &str,
    places: &[srx_proto::RoamPlaceDto],
    ops: &[srx_proto::RoamCanvasOpDto],
) -> String {
    let pid_esc = esc(place_id);
    let mut place_links = String::new();
    for p in places.iter().filter(|p| !p.archived).take(12) {
        let p_q = pct_encode_query(&p.place_id);
        place_links.push_str(&format!(
            "<a href=\"/canvas?place={p_q}\">{}</a> ",
            esc(&p.title)
        ));
    }
    if place_links.is_empty() {
        place_links.push_str("<a href=\"/canvas?place=global\">Global</a>");
    }
    let mut svg_items = String::new();
    let mut history = String::new();
    let mut draw_idx: usize = 0;
    for op in ops {
        let state = if op.undone { " [undone]" } else { "" };
        history.push_str(&format!(
            "<li><code>{}</code> by <strong>{}</strong> ({:?}){state}: <code>{}</code></li>",
            esc(&op.op_id),
            esc(&op.author_id),
            op.tool,
            esc(&op.payload_json)
        ));
        if !op.undone && draw_idx < 8 {
            let col = (draw_idx % 2) as u32;
            let row = (draw_idx / 2) as u32;
            let x = 12 + col * 192;
            let y = 14 + row * 40;
            let tx = x + 8;
            let ty = y + 20;
            let raw_lbl = serde_json::from_str::<serde_json::Value>(&op.payload_json)
                .ok()
                .and_then(|v| v.get("text").and_then(|t| t.as_str()).map(str::to_owned))
                .unwrap_or_else(|| op.payload_json.clone());
            let trunc: String = raw_lbl.chars().take(28).collect();
            let lbl = esc(&trunc);
            match op.tool {
                srx_proto::RoamCanvasTool::Box => svg_items.push_str(&format!(
                    "<rect x=\"{x}\" y=\"{y}\" width=\"176\" height=\"30\" fill=\"none\" stroke=\"currentColor\"/><text x=\"{tx}\" y=\"{ty}\">{lbl}</text>"
                )),
                srx_proto::RoamCanvasTool::Ellipse => {
                    let cx = x + 88;
                    let cy = y + 15;
                    svg_items.push_str(&format!(
                        "<ellipse cx=\"{cx}\" cy=\"{cy}\" rx=\"86\" ry=\"15\" fill=\"none\" stroke=\"currentColor\"/><text x=\"{tx}\" y=\"{ty}\">{lbl}</text>"
                    ));
                }
                srx_proto::RoamCanvasTool::Line
                | srx_proto::RoamCanvasTool::Arrow
                | srx_proto::RoamCanvasTool::Pen => {
                    let ly = y + 26;
                    let x2 = x + 176;
                    svg_items.push_str(&format!(
                        "<line x1=\"{x}\" y1=\"{ly}\" x2=\"{x2}\" y2=\"{ly}\" stroke=\"currentColor\"/><text x=\"{tx}\" y=\"{ty}\">{lbl}</text>"
                    ));
                }
                srx_proto::RoamCanvasTool::Text | srx_proto::RoamCanvasTool::Eraser => {
                    svg_items.push_str(&format!(
                        "<text x=\"{tx}\" y=\"{ty}\">{lbl}</text>"
                    ));
                }
            }
            draw_idx += 1;
        }
    }
    if history.is_empty() {
        history.push_str("<li>No canvas ops yet.</li>");
    }
    page_shell(
        "Canvas",
        &format!(
            "<h1>Collaborative Canvas</h1>\
<p>Place: <code>{pid_esc}</code> · Switch: {place_links}</p>\
<svg viewBox=\"0 0 400 180\" role=\"img\" aria-label=\"Shared Canvas\">\
<rect x=\"1\" y=\"1\" width=\"398\" height=\"178\" fill=\"none\" stroke=\"currentColor\"/>{svg_items}</svg>\
<form method=\"post\" action=\"/canvas/op\">\
<input type=\"hidden\" name=\"place_id\" value=\"{pid_esc}\">\
<input type=\"hidden\" name=\"action\" value=\"append\">\
<label>Tool <select name=\"tool\"><option value=\"text\" selected>Text</option><option value=\"box\">Box</option><option value=\"ellipse\">Ellipse</option><option value=\"line\">Line</option><option value=\"arrow\">Arrow</option><option value=\"pen\">Pen</option><option value=\"eraser\">Eraser</option></select></label>\
<label>Note to Agent <input name=\"text\" required></label>\
<button type=\"submit\">Add Canvas Op</button></form>\
<form method=\"post\" action=\"/canvas/op\">\
<input type=\"hidden\" name=\"place_id\" value=\"{pid_esc}\">\
<input type=\"hidden\" name=\"action\" value=\"undo\">\
<button type=\"submit\">Undo Last Op</button></form>\
<section><h2>Operations ({})</h2><ul>{history}</ul></section>",
            ops.len()
        ),
    )
}

/// Renders `GET /inbox` with live pending items from `srxd`.
pub fn render_roam_inbox_live(items: &[srx_proto::RoamInboxItemDto]) -> String {
    let pending = items.iter().filter(|i| i.status == "pending").count();
    let mut html = String::new();
    for i in items {
        let actions = if i.status == "pending" {
            let elevation_fields = if i.kind == srx_proto::RoamRequestKind::Elevation {
                " <label>Role <select name=\"granted_role\"><option value=\"\">Keep</option><option value=\"viewer\">viewer</option><option value=\"participant\">participant</option><option value=\"editor\">editor</option><option value=\"admin\">admin</option></select></label>\
<label>Receipt <input name=\"approval_receipt_id\" placeholder=\"approval receipt\"></label>"
            } else {
                ""
            };
            format!(
                " <form method=\"post\" action=\"/inbox/respond\">\
<input type=\"hidden\" name=\"request_id\" value=\"{id}\">\
<input type=\"hidden\" name=\"decision\" value=\"submitted\">{elevation_fields}\
<button type=\"submit\">Approve</button></form>\
<form method=\"post\" action=\"/inbox/respond\">\
<input type=\"hidden\" name=\"request_id\" value=\"{id}\">\
<input type=\"hidden\" name=\"decision\" value=\"declined\">\
<button type=\"submit\">Decline</button></form>",
                id = esc(&i.request_id)
            )
        } else {
            String::new()
        };
        html.push_str(&format!(
            "<li><code>{}</code> [{:?}] — {} ({}){actions}</li>",
            esc(&i.request_id),
            i.kind,
            esc(&i.title),
            esc(&i.status)
        ));
    }
    if html.is_empty() {
        html.push_str("<li>No pending requests.</li>");
    }
    page_shell(
        "Inbox",
        &format!(
            "<h1>Unified Request Inbox</h1><p>Pending requests: <strong>{pending}</strong></p>\
<p>Agent Admin elevations require explicit human ApprovalReceipt.</p>\
<section><h2>New Inbox Request</h2>\
<form method=\"post\" action=\"/inbox/create\">\
<label>Title <input name=\"title\" required></label>\
<label>Kind <select name=\"kind\">\
<option value=\"question\" selected>Question</option>\
<option value=\"elevation\">Elevation</option>\
<option value=\"make_thing\">MakeThing</option>\
<option value=\"sign_in\">SignIn</option>\
</select></label>\
<label>Place <input name=\"place_id\" value=\"global\"></label>\
<button type=\"submit\">Create Request</button></form></section>\
<ul>{html}</ul>"
        ),
    )
}

/// Renders `GET /invites` with live invites, place selector, and role setter from `srxd`.
pub fn render_roam_invites_live(
    invites: &[srx_proto::RoamInviteDto],
    places: &[srx_proto::RoamPlaceDto],
) -> String {
    render_roam_invites_live_at(invites, places, 0)
}

/// Renders `GET /invites` using `now_ns` to badge expired invites (`0` disables expiry check).
pub fn render_roam_invites_live_at(
    invites: &[srx_proto::RoamInviteDto],
    places: &[srx_proto::RoamPlaceDto],
    now_ns: i64,
) -> String {
    let mut place_opts = String::new();
    for p in places {
        if !p.archived {
            place_opts.push_str(&format!(
                "<option value=\"{id}\">{id} — {}</option>",
                esc(&p.title),
                id = esc(&p.place_id)
            ));
        }
    }
    if place_opts.is_empty() {
        place_opts.push_str("<option value=\"global\">global — Global</option>");
    }
    let mut html = String::new();
    for inv in invites {
        let expired = inv.revoked_ns.is_none()
            && now_ns > 0
            && inv.expires_ns > 0
            && now_ns >= inv.expires_ns;
        let exhausted = inv.revoked_ns.is_none()
            && !expired
            && inv.max_uses > 0
            && inv.used_count >= inv.max_uses;
        let status_lbl = if expired {
            " [expired]"
        } else if exhausted {
            " [exhausted]"
        } else {
            ""
        };
        let revoke = if inv.revoked_ns.is_none() {
            format!(
                " <form method=\"post\" action=\"/invites/revoke\">\
<input type=\"hidden\" name=\"invite_id\" value=\"{}\">\
<button type=\"submit\">Revoke</button></form>",
                esc(&inv.invite_id)
            )
        } else {
            " [revoked]".to_owned()
        };
        html.push_str(&format!(
            "<li><code><a href=\"/r/{slug_q}\">/r/{slug}</a></code> — place={} role={:?} uses={}/{}{status_lbl}{revoke}</li>",
            esc(&inv.scope_place_id),
            inv.role,
            inv.used_count,
            inv.max_uses,
            slug_q = pct_encode_query(&inv.slug),
            slug = esc(&inv.slug)
        ));
    }
    if html.is_empty() {
        html.push_str("<li>No invites created yet.</li>");
    }
    page_shell(
        "Invites & Roles",
        &format!(
            "<h1>Invites &amp; Roles</h1>\
<p>Roles: <code>Viewer</code> &lt; <code>Participant</code> &lt; <code>Editor</code> &lt; <code>Admin</code> (invite links never grant Admin directly).</p>\
<section><h2>Create Invite</h2>\
<form method=\"post\" action=\"/invites/create\">\
<label>Place <select name=\"scope_place_id\">{place_opts}</select></label>\
<label>Role <select name=\"role\"><option>viewer</option><option selected>participant</option><option>editor</option></select></label>\
<label>TTL secs <input name=\"ttl_secs\" type=\"number\" value=\"3600\"></label>\
<label>Max uses <input name=\"max_uses\" type=\"number\" value=\"0\"></label>\
<button type=\"submit\">Create Invite (/r/&lt;slug&gt;)</button></form><ul>{html}</ul></section>\
<section><h2>Set Place Role</h2>\
<form method=\"post\" action=\"/roles/set\">\
<label>Place <select name=\"place_id\">{place_opts}</select></label>\
<label>Principal <input name=\"principal_id\" required></label>\
<label>Role <select name=\"role\"><option value=\"none\">none (revoke)</option><option>viewer</option><option selected>participant</option><option>editor</option><option>admin</option></select></label>\
<label>Approval receipt <input name=\"approval_receipt_id\"></label>\
<button type=\"submit\">Set Role</button></form></section>"
        ),
    )
}

/// Renders `GET /steps` with live step rows from `srxd`.
pub fn render_roam_steps_live(info: &srx_proto::RoamStepsInfoResp) -> String {
    let mut items = String::new();
    for s in &info.steps {
        items.push_str(&format!(
            "<li>#{idx} <strong>{}</strong> ({}) — {} ({} ms)</li>",
            esc(&s.label),
            esc(&s.kind),
            esc(&s.status),
            s.duration_ms,
            idx = s.step_index
        ));
    }
    if items.is_empty() {
        items.push_str("<li>No steps recorded yet.</li>");
    }
    page_shell(
        "Steps",
        &format!(
            "<h1>Agent Steps Timeline</h1>\
<form method=\"get\" action=\"/steps\"><label>Session <input name=\"session\" value=\"{sid}\"></label><button type=\"submit\">Inspect</button></form>\
<p>Session: <code>{sid}</code></p><ol>{items}</ol>",
            sid = esc(&info.session_id)
        ),
    )
}

/// Renders `GET /session-info` with all 6 live inspector tabs from `srxd`.
pub fn render_roam_session_info_live(info: &srx_proto::RoamStepsInfoResp) -> String {
    page_shell(
        "Session Info",
        &format!(
            "<h1>Session Info (6 Tabs)</h1>\
<form method=\"get\" action=\"/session-info\"><label>Session <input name=\"session\" value=\"{sid}\"></label><button type=\"submit\">Inspect</button></form>\
<p>Session: <code>{sid}</code></p>\
<details open><summary>Overview</summary><p>{}</p></details>\
<details><summary>Trace</summary><p>{}</p></details>\
<details><summary>Prompt</summary><p>{}</p></details>\
<details><summary>Context</summary><p>{}</p></details>\
<details><summary>Data</summary><p>{}</p></details>\
<details><summary>Tasks</summary><p>{}</p></details>",
            esc(&info.overview),
            esc(&info.trace_summary),
            esc(&info.prompt_summary),
            esc(&info.context_summary),
            esc(&info.data_summary),
            esc(&info.tasks_summary),
            sid = esc(&info.session_id)
        ),
    )
}

/// Renders `GET /roam/docs` with plugin documentation index, outline, and body.
pub fn render_roam_docs_live(resp: &srx_proto::RoamDocsResp, selected: &str) -> String {
    let mut index = String::new();
    for d in &resp.docs {
        let id_q = pct_encode_query(&d.id);
        index.push_str(&format!(
            "<li><a href=\"/roam/docs?doc={id_q}\"><code>{id}</code></a> — {} ({})</li>",
            esc(&d.title),
            esc(&d.state),
            id = esc(&d.id)
        ));
    }
    let sel_q = pct_encode_query(selected);
    let mut headings = String::new();
    for h in &resp.headings {
        let heading_text = h.trim_start_matches('#').trim();
        let sec_q = pct_encode_query(heading_text);
        headings.push_str(&format!(
            "<li><a href=\"/roam/docs?doc={sel_q}&amp;section={sec_q}\">{}</a></li>",
            esc(h)
        ));
    }
    let heading_block = if headings.is_empty() {
        String::new()
    } else {
        format!("<section><h2>Outline</h2><ul>{headings}</ul></section>")
    };
    let body_block = if resp.body.is_empty() {
        String::new()
    } else {
        format!("<article><pre>{}</pre></article>", esc(&resp.body))
    };
    let view_toggle = if selected == "index" {
        String::new()
    } else {
        format!(
            "<p><a href=\"/roam/docs?doc={sel_q}&amp;outline=1\">Outline</a> | <a href=\"/roam/docs?doc={sel_q}\">Full Doc</a></p>"
        )
    };
    page_shell(
        "Docs",
        &format!(
            "<h1>Roam Docs</h1>\
<p><a href=\"/roam/docs\">All Docs</a> | <a href=\"/roam/docs?doc=roam.plugins\">Plugins Guide</a> | <a href=\"/roam/docs?doc=roam.apps\">Apps Guide</a> | <a href=\"/roam/docs?doc=roam.places\">Places Guide</a></p>\
<p>Active document: <code>{}</code></p>{view_toggle}\
<section><h2>Index ({})</h2><ul>{index}</ul></section>{heading_block}{body_block}",
            esc(selected),
            resp.docs.len()
        ),
    )
}

/// Renders `GET /r/<slug>` invite landing page without JavaScript.
pub fn render_roam_invite_landing(slug: &str, invite: Option<&srx_proto::RoamInviteDto>) -> String {
    render_roam_invite_landing_at(slug, invite, 0)
}

/// Renders `GET /r/<slug>` using `now_ns` to distinguish expired invites (`0` disables expiry check).
pub fn render_roam_invite_landing_at(
    slug: &str,
    invite: Option<&srx_proto::RoamInviteDto>,
    now_ns: i64,
) -> String {
    let body = match invite {
        Some(inv)
            if inv.revoked_ns.is_none()
                && now_ns > 0
                && inv.expires_ns > 0
                && now_ns >= inv.expires_ns =>
        {
            format!(
                "<h1>Invite Expired</h1><p>Link <code>/r/{}</code> has expired.</p>",
                esc(slug)
            )
        }
        Some(inv)
            if inv.revoked_ns.is_none() && inv.max_uses > 0 && inv.used_count >= inv.max_uses =>
        {
            format!(
                "<h1>Invite Exhausted</h1><p>Link <code>/r/{}</code> has reached its maximum uses ({}/{}).</p>",
                esc(slug),
                inv.used_count,
                inv.max_uses
            )
        }
        Some(inv) if inv.revoked_ns.is_none() => format!(
            "<h1>Sharbh Invite</h1><p>Link: <code>/r/{slug_e}</code></p>\
<p>Place: <code>{}</code> · Role: <strong>{:?}</strong> · Uses: {}/{}</p>\
<p>Invite links never grant Admin directly.</p>\
<form method=\"post\" action=\"/r/{slug_q}/redeem\">\
<label>Principal <input name=\"principal_id\" required></label>\
<button type=\"submit\">Accept Invite</button></form>",
            esc(&inv.scope_place_id),
            inv.role,
            inv.used_count,
            inv.max_uses,
            slug_e = esc(slug),
            slug_q = pct_encode_query(slug)
        ),
        Some(_) => format!(
            "<h1>Invite Revoked</h1><p>Link <code>/r/{}</code> is revoked.</p>",
            esc(slug)
        ),
        None => format!(
            "<h1>Invite Not Found</h1><p>Link <code>/r/{}</code> is unknown or expired.</p>",
            esc(slug)
        ),
    };
    page_shell("Invite", &body)
}

/// Renders `GET /widgets` with live declarative Widget Things (`0 B JS`).
pub fn render_roam_widgets_live(
    places: &[srx_proto::RoamPlaceDto],
    widgets: &[srx_proto::RoamThingDto],
) -> String {
    let mut place_opts = String::new();
    for p in places {
        if !p.archived {
            place_opts.push_str(&format!(
                "<option value=\"{id}\">{id} — {}</option>",
                esc(&p.title),
                id = esc(&p.place_id)
            ));
        }
    }
    if place_opts.is_empty() {
        place_opts.push_str("<option value=\"global\">global — Global</option>");
    }
    let mut cards = String::new();
    for w in widgets {
        cards.push_str(&format!(
            "<li><strong>{}</strong> [<code>{}</code>] — <code>{}</code> (download confirmation required)</li>",
            esc(&w.title),
            esc(&w.place_id),
            esc(&w.payload_json)
        ));
    }
    if cards.is_empty() {
        cards.push_str("<li>No widgets registered yet.</li>");
    }
    page_shell(
        "Widgets",
        &format!(
            "<h1>Declarative Widgets (0 B JS)</h1>\
<p>All widgets render as declarative UiSlotTree cards with zero arbitrary iframe JavaScript.</p>\
<p>Downloads require explicit user confirmation.</p>\
<section><h2>Create Widget</h2>\
<form method=\"post\" action=\"/things/create\">\
<input type=\"hidden\" name=\"kind\" value=\"widget\">\
<input type=\"hidden\" name=\"return_to\" value=\"/widgets\">\
<label>Title <input name=\"title\" required></label>\
<label>Place <select name=\"place_id\">{place_opts}</select></label>\
<button type=\"submit\">Create Widget</button></form></section>\
<section><h2>Widgets ({})</h2><ul>{cards}</ul></section>",
            widgets.len()
        ),
    )
}

/// Renders dry-run `MovePreview` confirmation page for `POST /places/move` (`dry_run=1`).
pub fn render_roam_move_preview(preview: &srx_proto::RoamPlaceMoveResp) -> String {
    let lost = if preview.lost_inherited_things.is_empty() {
        "None".to_owned()
    } else {
        preview
            .lost_inherited_things
            .iter()
            .map(|t| esc(t))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let old_parent = preview.old_parent_id.as_deref().unwrap_or("none");
    page_shell(
        "Move Preview",
        &format!(
            "<h1>Place Move Preview</h1>\
<p>Place: <code>{pid}</code> · Old Parent: <code>{}</code> · Target Parent: <code>{tgt}</code></p>\
<p>Subtree size: <strong>{}</strong> · Lost principals: <strong>{}</strong> · Lost inherited things: {lost}</p>\
<form method=\"post\" action=\"/places/move\">\
<input type=\"hidden\" name=\"place_id\" value=\"{pid}\">\
<input type=\"hidden\" name=\"target_parent_id\" value=\"{tgt}\">\
<input type=\"hidden\" name=\"dry_run\" value=\"0\">\
<button type=\"submit\">Confirm Move</button></form>\
<p><a href=\"/places\">Cancel</a></p>",
            esc(old_parent),
            preview.subtree_size,
            preview.lost_principals_count,
            pid = esc(&preview.place_id),
            tgt = esc(&preview.target_parent_id)
        ),
    )
}

/// Renders `GET /search` with live hits from `srxd`.
pub fn render_roam_search_live(
    query: &str,
    place_filter: &str,
    hits: &[srx_proto::RoamMessageHitDto],
) -> String {
    let mut html = String::new();
    for h in hits {
        html.push_str(&format!(
            "<li><code>{}</code> [{}]: {}</li>",
            esc(&h.session_id),
            esc(&h.sender_label),
            esc(&h.snippet)
        ));
    }
    page_shell(
        "Message Search",
        &format!(
            "<h1>Message Search</h1><form method=\"get\" action=\"/search\">\
<label>Query <input name=\"q\" value=\"{}\"></label>\
<label>Place <input name=\"place\" value=\"{}\" placeholder=\"all\"></label>\
<button type=\"submit\">Search</button></form>\
<p>Searches scrubbed committed text without waking idle session workers.</p><ul>{html}</ul>",
            esc(query),
            esc(place_filter)
        ),
    )
}

#[cfg(test)]
mod roam_web_tests {
    use super::*;

    #[test]
    fn all_roam_ssr_pages_emit_zero_js_zero_inline_style_and_zero_storage() {
        let pages = [
            render_roam_home(0b11, "home"),
            render_roam_places(false),
            render_roam_inbox(2),
            render_roam_invites(),
            render_roam_steps(),
            render_roam_session_info(),
            render_roam_canvas(),
            render_roam_canvas_live(
                "global",
                &[],
                &[srx_proto::RoamCanvasOpDto {
                    op_id: "op-1".to_owned(),
                    place_id: "global".to_owned(),
                    author_id: "web-operator".to_owned(),
                    tool: srx_proto::RoamCanvasTool::Box,
                    payload_json: "{\"text\":\"hi\"}".to_owned(),
                    undone: false,
                    created_ns: 1,
                }],
            ),
            render_roam_places_live(
                true,
                true,
                "p-1",
                &[srx_proto::RoamPlaceDto {
                    place_id: "p-1".to_owned(),
                    parent_id: Some("global".to_owned()),
                    kind: srx_proto::RoamPlaceKind::Project,
                    title: "Demo".to_owned(),
                    private_flag: false,
                    inherit_things: true,
                    pinned: false,
                    archived: false,
                    updated_ns: 1,
                }],
                &[srx_proto::RoamThingDto {
                    thing_id: "t-1".to_owned(),
                    place_id: "p-1".to_owned(),
                    kind: srx_proto::RoamThingKind::Document,
                    inherit_mode: srx_proto::RoamInheritMode::OverrideHere,
                    title: "Spec".to_owned(),
                    payload_json: "{}".to_owned(),
                    updated_ns: 1,
                }],
                &[],
            ),
            render_roam_widgets(),
            render_roam_widgets_live(&[], &[]),
            render_roam_move_preview(&srx_proto::RoamPlaceMoveResp::default()),
            render_roam_search("<script>alert(1)</script>"),
            render_roam_plugins(&[], true),
            render_roam_steps_live(&srx_proto::RoamStepsInfoResp::default()),
            render_roam_session_info_live(&srx_proto::RoamStepsInfoResp::default()),
            render_roam_docs_live(&srx_proto::RoamDocsResp::default(), "srx.auth"),
            render_roam_invite_landing("abc", None),
            render_roam_inbox_live(&[srx_proto::RoamInboxItemDto {
                request_id: "r-1".to_owned(),
                place_id: "global".to_owned(),
                session_id: "s-1".to_owned(),
                kind: srx_proto::RoamRequestKind::Question,
                title: "Proceed?".to_owned(),
                detail_json: "{}".to_owned(),
                status: "pending".to_owned(),
                created_ns: 0,
                resolved_ns: None,
            }]),
            render_roam_invites_live(
                &[srx_proto::RoamInviteDto {
                    invite_id: "i-1".to_owned(),
                    slug: "xyz".to_owned(),
                    scope_place_id: "global".to_owned(),
                    scope_thing_id: None,
                    role: srx_proto::RoamRole::Participant,
                    max_uses: 5,
                    used_count: 0,
                    expires_ns: 100,
                    revoked_ns: None,
                }],
                &[srx_proto::RoamPlaceDto {
                    place_id: "global".to_owned(),
                    parent_id: None,
                    kind: srx_proto::RoamPlaceKind::Global,
                    title: "Global".to_owned(),
                    private_flag: false,
                    inherit_things: true,
                    pinned: true,
                    archived: false,
                    updated_ns: 0,
                }],
            ),
        ];
        for html in &pages {
            assert!(!html.contains("<script"));
            assert!(!html.contains("style="));
            assert!(!html.contains(concat!("local", "Storage")));
            assert!(!html.contains("indexedDB"));
            assert!(!html.contains("serviceWorker"));
            assert!(html.contains("href=\"/assets/app.css\""));
            assert!(html.contains("href=\"/assets/theme/sharbh/dark/std.css\""));
        }
    }

    #[test]
    fn places_live_preserves_query_state_and_docs_index_omits_broken_toggle() {
        let places = [
            srx_proto::RoamPlaceDto {
                place_id: "global".to_owned(),
                parent_id: None,
                kind: srx_proto::RoamPlaceKind::Global,
                title: "Global".to_owned(),
                private_flag: false,
                inherit_things: true,
                pinned: true,
                archived: false,
                updated_ns: 0,
            },
            srx_proto::RoamPlaceDto {
                place_id: "p-1".to_owned(),
                parent_id: Some("global".to_owned()),
                kind: srx_proto::RoamPlaceKind::Project,
                title: "Demo".to_owned(),
                private_flag: false,
                inherit_things: true,
                pinned: false,
                archived: false,
                updated_ns: 1,
            },
        ];
        let html = render_roam_places_live(false, true, "p-1", &places, &[], &[]);
        assert!(html.contains("/places?place=p-1&amp;all=1&amp;archived=1"));
        assert!(html.contains("/places?place=p-1&amp;all=0&amp;archived=1"));
        assert!(html.contains("/places?place=p-1&amp;all=0\">Hide archived"));
        assert!(html.contains("<option value=\"p-1\" selected>"));
        assert!(html.contains("<a href=\"/\">Settings</a>"));

        let docs_index = render_roam_docs_live(&srx_proto::RoamDocsResp::default(), "index");
        assert!(!docs_index.contains("doc=index&amp;outline=1"));
        assert!(!docs_index.contains("?doc=index\""));

        let docs_guide = render_roam_docs_live(&srx_proto::RoamDocsResp::default(), "roam.plugins");
        assert!(docs_guide.contains("/roam/docs?doc=roam.plugins&amp;outline=1"));
        assert!(docs_guide.contains("/roam/docs?doc=roam.plugins\""));

        let elev = render_roam_inbox_live(&[srx_proto::RoamInboxItemDto {
            request_id: "r-elev".to_owned(),
            place_id: "global".to_owned(),
            session_id: "s-1".to_owned(),
            kind: srx_proto::RoamRequestKind::Elevation,
            title: "Elevate?".to_owned(),
            detail_json: "{}".to_owned(),
            status: "pending".to_owned(),
            created_ns: 0,
            resolved_ns: None,
        }]);
        assert!(elev.contains("name=\"granted_role\""));
        assert!(elev.contains("name=\"approval_receipt_id\""));
        assert!(!elev.contains("<script"));
        assert!(!elev.contains("style="));

        let info = srx_proto::RoamStepsInfoResp {
            session_id: "s-<x>".to_owned(),
            ..srx_proto::RoamStepsInfoResp::default()
        };
        let steps_html = render_roam_steps_live(&info);
        assert!(steps_html.contains("action=\"/steps\""));
        assert!(steps_html.contains("value=\"s-&lt;x&gt;\""));
        let sess_html = render_roam_session_info_live(&info);
        assert!(sess_html.contains("action=\"/session-info\""));
        assert!(sess_html.contains("value=\"s-&lt;x&gt;\""));
    }

    #[test]
    fn plugins_hide_toggle_for_refused_still_running_and_invites_show_exhausted() {
        let html = render_roam_plugins(
            &[srx_proto::RoamPluginRowDto {
                name: "acme.stale".to_owned(),
                title: "Stale".to_owned(),
                description: "Needs reload".to_owned(),
                version: Some("1.0.0".to_owned()),
                source: srx_proto::RoamPluginSourceKind::InstanceFolder,
                path: "inst/acme.stale".to_owned(),
                required: false,
                enabled: false,
                verdict: srx_proto::RoamPluginVerdict::RefusedStillRunning,
                requires: Vec::new(),
                warnings: Vec::new(),
                reason: Some("refused".to_owned()),
            }],
            true,
        );
        assert!(!html.contains("action=\"/roam/plugins/toggle\""));
        assert!(!html.contains("<script"));
        assert!(!html.contains("style="));

        let inv = srx_proto::RoamInviteDto {
            invite_id: "inv-1".to_owned(),
            slug: "slug-1".to_owned(),
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: srx_proto::RoamRole::Participant,
            max_uses: 1,
            used_count: 1,
            expires_ns: 100,
            revoked_ns: None,
        };
        let landing = render_roam_invite_landing("slug-1", Some(&inv));
        assert!(landing.contains("Invite Exhausted"));
        assert!(!landing.contains("/redeem"));

        let list = render_roam_invites_live(&[inv], &[]);
        assert!(list.contains("[exhausted]"));
        assert!(list.contains("<option value=\"none\">none (revoke)</option>"));
        assert!(render_roam_places(true).contains("href=\"/places?all=0\""));
    }

    #[test]
    fn invites_and_landing_at_mark_expired_without_redeem_form() {
        let expired_inv = srx_proto::RoamInviteDto {
            invite_id: "inv-exp".to_owned(),
            slug: "exp-slug".to_owned(),
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: srx_proto::RoamRole::Participant,
            max_uses: 2,
            used_count: 2,
            expires_ns: 500,
            revoked_ns: None,
        };
        let list = render_roam_invites_live_at(std::slice::from_ref(&expired_inv), &[], 500);
        assert!(list.contains("[expired]"));
        assert!(!list.contains("[exhausted]"));
        assert!(!list.contains("<script"));
        assert!(!list.contains("style="));

        let landing = render_roam_invite_landing_at("exp-slug", Some(&expired_inv), 500);
        assert!(landing.contains("Invite Expired"));
        assert!(!landing.contains("/redeem"));
        assert!(!landing.contains("<script"));
        assert!(!landing.contains("style="));
    }

    #[test]
    fn places_live_omits_move_form_for_archived_places() {
        let places = [
            srx_proto::RoamPlaceDto {
                place_id: "global".to_owned(),
                parent_id: None,
                kind: srx_proto::RoamPlaceKind::Global,
                title: "Global".to_owned(),
                private_flag: false,
                inherit_things: true,
                pinned: true,
                archived: false,
                updated_ns: 0,
            },
            srx_proto::RoamPlaceDto {
                place_id: "p-active".to_owned(),
                parent_id: Some("global".to_owned()),
                kind: srx_proto::RoamPlaceKind::Project,
                title: "Active".to_owned(),
                private_flag: false,
                inherit_things: true,
                pinned: false,
                archived: false,
                updated_ns: 1,
            },
            srx_proto::RoamPlaceDto {
                place_id: "p-arch".to_owned(),
                parent_id: Some("global".to_owned()),
                kind: srx_proto::RoamPlaceKind::Project,
                title: "Archived".to_owned(),
                private_flag: false,
                inherit_things: true,
                pinned: false,
                archived: true,
                updated_ns: 2,
            },
        ];
        let html = render_roam_places_live(false, true, "p-active", &places, &[], &[]);
        assert!(html.contains(
            "action=\"/places/move\"><input type=\"hidden\" name=\"place_id\" value=\"p-active\""
        ));
        assert!(!html.contains(
            "action=\"/places/move\"><input type=\"hidden\" name=\"place_id\" value=\"p-arch\""
        ));
        assert!(html.contains(
            "value=\"p-arch\"><input type=\"hidden\" name=\"restore\" value=\"true\"><button type=\"submit\">Restore</button>"
        ));
        assert!(!html.contains("<script"));
        assert!(!html.contains("style="));
    }
}
