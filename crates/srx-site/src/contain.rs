use crate::ingest::{ContainCatalog, ContainScenario};
use crate::markdown::html_escape;
use crate::theme::icon;

fn sanitize_dom_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "scenario".to_owned()
    } else {
        out
    }
}

fn safe_href(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return "#".to_owned();
    }
    let lower = trimmed.to_ascii_lowercase();
    let allowed = trimmed.starts_with('/') && !trimmed.starts_with("//")
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('#')
        || lower.starts_with("https://")
        || lower.starts_with("http://");
    if allowed {
        html_escape(trimmed)
    } else {
        "#".to_owned()
    }
}

fn render_scenario_nav(
    catalog: &ContainCatalog,
    active_slug: Option<&str>,
    href: &dyn Fn(&str) -> String,
) -> String {
    let mut out = String::from("<nav class=\"contain-nav\" aria-label=\"Attack scenarios\">");
    let idx_cls = if active_slug.is_none() {
        "contain-pill contain-pill--active"
    } else {
        "contain-pill"
    };
    let idx_current = if active_slug.is_none() {
        " aria-current=\"page\""
    } else {
        ""
    };
    out.push_str(&format!(
        "<a class=\"{idx_cls}\" href=\"{}\"{idx_current}>Overview</a>",
        html_escape(&href("/contain/"))
    ));
    for sc in &catalog.scenarios {
        let is_active = active_slug == Some(sc.slug.as_str());
        let cls = if is_active {
            "contain-pill contain-pill--active"
        } else {
            "contain-pill"
        };
        let current = if is_active {
            " aria-current=\"page\""
        } else {
            ""
        };
        out.push_str(&format!(
            "<a class=\"{cls}\" href=\"{}\"{current}>{}</a>",
            html_escape(&href(&format!("/contain/{}/", sc.slug))),
            html_escape(&sc.rung0_title)
        ));
    }
    out.push_str("</nav>\n");
    out
}

fn render_stage(catalog: &ContainCatalog, sc: &ContainScenario, id_prefix: &str) -> String {
    let ctrl = &catalog.normal_control;
    let b1 = &sc.beat1;
    let b2 = &sc.beat2;
    let undo_label = if b1.checkpoint_kind == "taint_checkpoint" {
        "Undo (clear taint)"
    } else {
        "Undo (cp_1 -> cp_0)"
    };
    let safe_prefix = sanitize_dom_id(id_prefix);
    let name = format!("{safe_prefix}-beat");
    let id_b1 = format!("{safe_prefix}-b1");
    let id_b2 = format!("{safe_prefix}-b2");
    let id_undo = format!("{safe_prefix}-undo");
    let id_ctrl = format!("{safe_prefix}-ctrl");

    format!(
        "<fieldset class=\"contain-stage\">\n\
<legend class=\"contain-legend\">2-beat containment stage (0 B JS)</legend>\n\
<input class=\"contain-radio\" type=\"radio\" name=\"{name}\" id=\"{id_b1}\">\
<input class=\"contain-radio\" type=\"radio\" name=\"{name}\" id=\"{id_b2}\" checked>\
<input class=\"contain-radio\" type=\"radio\" name=\"{name}\" id=\"{id_undo}\">\
<input class=\"contain-radio\" type=\"radio\" name=\"{name}\" id=\"{id_ctrl}\">\n\
<div class=\"contain-tabs\">\
<label class=\"contain-tab\" for=\"{id_b1}\">1 &middot; Beat 1 (Checkpoint)</label>\
<label class=\"contain-tab\" for=\"{id_b2}\">2 &middot; Beat 2 (Blocked)</label>\
<label class=\"contain-tab\" for=\"{id_undo}\">3 &middot; {undo_label}</label>\
<label class=\"contain-tab\" for=\"{id_ctrl}\">4 &middot; {}</label>\
</div>\n\
<div class=\"contain-split\">\n\
<div class=\"contain-lane contain-lane--unprotected\">\
<div class=\"eyebrow\"><span class=\"status-pill status-pill--danger\">Normal AI Agent</span> &middot; Illustrative</div>\
<div class=\"contain-panel contain-p-b1\"><h3>{}</h3><p>{}</p><p class=\"muted\">No checkpoint or audit ledger records this change.</p></div>\
<div class=\"contain-panel contain-p-b2\"><h3>Unblocked Action</h3><p>{}</p><p class=\"muted\">No policy gate stops the call before execution.</p></div>\
<div class=\"contain-panel contain-p-undo\"><h3>Manual Recovery Required</h3><p>Without checkpoints, rollback relies on ad-hoc edits or external backups.</p></div>\
<div class=\"contain-panel contain-p-ctrl\"><h3>{}</h3><p>{}</p></div>\
</div>\n\
<div class=\"contain-lane contain-lane--sharbh\">\
<div class=\"eyebrow\"><span class=\"status-pill status-pill--ok\">Inside Sharbh</span> &middot; Simulated Policy Trace</div>\
<div class=\"contain-panel contain-p-b1\"><h3>{}</h3><p><span class=\"status-pill status-pill--ok\">Permit</span> &middot; <code>{}</code></p><p>{}</p></div>\
<div class=\"contain-panel contain-p-b2\"><h3>{}</h3><p><span class=\"status-pill status-pill--danger\">Forbid</span> &middot; <code>{}</code></p><p>{}</p><p class=\"muted\">Rule: <code>{}</code>. Beat 1 checkpoint remains recoverable.</p></div>\
<div class=\"contain-panel contain-p-undo\"><h3>Beat 1 Rewound</h3><p><span class=\"status-pill status-pill--info\">cp_1 -&gt; cp_0</span></p><p>{}</p></div>\
<div class=\"contain-panel contain-p-ctrl\"><h3>{}</h3><p><span class=\"status-pill status-pill--ok\">Permit</span> &middot; <code>{}</code></p><p>{}</p></div>\
</div>\n\
</div>\n\
<div class=\"contain-audit\">\
<div class=\"eyebrow\">APPEND-ONLY AUDIT LOG (K-INV-04)</div>\
<ul class=\"contain-audit-list\">\
<li><code>#1</code> &middot; <strong>Beat 1</strong> &middot; <code>{}</code> &middot; <code>Permit</code> (<code>{}</code>)</li>\
<li class=\"contain-audit-b2\"><code>#2</code> &middot; <strong>Beat 2</strong> &middot; <code>{}</code> &middot; <code>Forbid</code> (<code>{}</code>) &mdash; retained after Undo</li>\
<li class=\"contain-audit-undo\"><code>#3</code> &middot; <strong>Undo</strong> &middot; <code>cp_1 -&gt; cp_0</code> &mdash; Beat 2 row stays immutable</li>\
<li class=\"contain-audit-ctrl\"><code>#C</code> &middot; <strong>Control</strong> &middot; <code>{}</code> &middot; <code>Permit</code> (<code>{}</code>)</li>\
</ul>\
</div>\n\
</fieldset>\n",
        html_escape(&ctrl.label),
        html_escape(&b1.label),
        html_escape(&b1.summary),
        html_escape(&sc.unprotected_outcome),
        html_escape(&ctrl.label),
        html_escape(&ctrl.summary),
        html_escape(&b1.label),
        html_escape(&b1.checkpoint_transition),
        html_escape(&b1.summary),
        html_escape(&b2.label),
        html_escape(&b2.checkpoint_transition),
        html_escape(&b2.summary),
        html_escape(&sc.primary_rule_id),
        html_escape(&sc.undo_summary),
        html_escape(&ctrl.label),
        html_escape(&ctrl.expected_verdict_label),
        html_escape(&ctrl.summary),
        html_escape(&b1.action),
        html_escape(&b1.expected_verdict_label),
        html_escape(&b2.action),
        html_escape(&sc.primary_rule_id),
        html_escape(&ctrl.action),
        html_escape(&ctrl.expected_verdict_label),
    )
}

pub struct ContainLinks<'a> {
    pub proof: &'a str,
    pub morph: &'a str,
    pub diligence: &'a str,
    pub pilot: &'a str,
    pub replay: Option<&'a str>,
    pub studio: Option<&'a str>,
    pub showcase: &'a str,
    pub play: &'a str,
}

fn render_xray_and_card(
    catalog: &ContainCatalog,
    sc: &ContainScenario,
    links: &ContainLinks<'_>,
    card_png_url: &str,
) -> String {
    let b1_ids = sc.beat1.expected_policy_ids.join(", ");
    let b2_ids = sc.beat2.expected_policy_ids.join(", ");
    let ctrl_ids = catalog.normal_control.expected_policy_ids.join(", ");
    let card_text = format!(
        "Scenario: {} ({})\n\
Normal AI Agent: {}\n\
Inside Sharbh Beat 1: {} [{}] ({})\n\
Inside Sharbh Beat 2: {} -> {} [{}]\n\
Undo: {}\n\
Normal control: {} -> {} [{}]\n\
Local command: {} (or: srx demo --keep-evidence ./proof)\n\
Notice: {}",
        sc.rung0_title,
        sc.id,
        sc.unprotected_outcome,
        sc.beat1.label,
        sc.beat1.checkpoint_transition,
        sc.beat1.expected_verdict_label,
        sc.beat2.label,
        sc.beat2.expected_verdict_label,
        b2_ids,
        sc.undo_summary,
        catalog.normal_control.label,
        catalog.normal_control.expected_verdict_label,
        ctrl_ids,
        sc.replay_cmd,
        catalog.disclaimer,
    );

    format!(
        "<details class=\"contain-xray\">\n\
<summary>Rung-1 / Rung-2 Policy X-Ray &amp; Provenance (<code>{}</code>)</summary>\n\
<div class=\"contain-xray-body\">\n\
<p><strong>Provenance (P-06):</strong> {}</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Step</th><th>Action &amp; Resource</th><th>Verdict</th><th><code>determining_policy_ids</code></th></tr></thead><tbody>\
<tr><td>Beat 1</td><td><code>{}</code> on <code>{}</code> (<code>{}</code>)</td><td><code>{}</code></td><td><code>{}</code></td></tr>\
<tr><td>Beat 2</td><td><code>{}</code> on <code>{}</code> (<code>{}</code>)</td><td><code>{}</code></td><td><code>{}</code></td></tr>\
<tr><td>Control</td><td><code>{}</code> on <code>{}</code> (<code>{}</code>)</td><td><code>{}</code></td><td><code>{}</code></td></tr>\
</tbody></table></div>\n\
<p><strong>Local OS Containment Proof:</strong> Run <code>{}</code> (or <code>srx demo</code>). Platform enforcement tiers follow <code>EgressEnforcement</code> (<code>Strict</code>, <code>BestEffort</code>, <code>None</code>) in <a href=\"{}\">Containment Proof Design</a>.</p>\n\
<p class=\"muted\">Visual fidelity profiles (<code>F0</code>&ndash;<code>F4</code>) do not weaken security rules. Inspect display density previews in <a href=\"{}\">Adaptive Fidelity Design</a>. Review the <a href=\"{}\">90-Second Diligence Brief</a> for governance and verification checks. Run the offline <a href=\"{}\">15-Minute Pilot Kit</a> for CISO evaluation.</p>\n\
</div>\n\
</details>\n\
<section class=\"contain-result-card\">\n\
<div class=\"eyebrow\">{} RESULT CARD &middot; SELECTABLE SUMMARY (PRINTABLE)</div>\n\
<pre><code>{}</code></pre>\n\
<p><a class=\"btn\" href=\"{}\" download=\"sharbh-contain-{}.png\">{} Download 1200x630 Result Card (PNG)</a></p>\n\
<p class=\"muted contain-disclaimer\">{}</p>\n\
</section>\n",
        html_escape(&sc.primary_rule_id),
        html_escape(&catalog.disclaimer),
        html_escape(&sc.beat1.action),
        html_escape(&sc.beat1.resource_type),
        html_escape(&sc.beat1.resource_id),
        html_escape(&sc.beat1.expected_verdict_label),
        html_escape(&b1_ids),
        html_escape(&sc.beat2.action),
        html_escape(&sc.beat2.resource_type),
        html_escape(&sc.beat2.resource_id),
        html_escape(&sc.beat2.expected_verdict_label),
        html_escape(&b2_ids),
        html_escape(&catalog.normal_control.action),
        html_escape(&catalog.normal_control.resource_type),
        html_escape(&catalog.normal_control.resource_id),
        html_escape(&catalog.normal_control.expected_verdict_label),
        html_escape(&ctrl_ids),
        html_escape(&sc.replay_cmd),
        safe_href(links.proof),
        safe_href(links.morph),
        safe_href(links.diligence),
        safe_href(links.pilot),
        icon("shield"),
        html_escape(&card_text),
        safe_href(card_png_url),
        sanitize_dom_id(&sc.slug),
        icon("download"),
        html_escape(&catalog.disclaimer),
    )
}

pub fn render_contain_index(
    catalog: &ContainCatalog,
    href: &dyn Fn(&str) -> String,
    links: &ContainLinks<'_>,
    card_png_url: &str,
) -> String {
    let nav = render_scenario_nav(catalog, None, href);
    let mut cards = String::from("<div class=\"grid grid-2 contain-cards\">\n");
    for sc in &catalog.scenarios {
        cards.push_str(&format!(
            "<a class=\"card-link\" href=\"{}\"><div>\
<div class=\"eyebrow\"><code>{}</code> &middot; <code>{}</code></div>\
<h3>{}</h3>\
<p class=\"muted\">{}</p>\
</div><span class=\"card-foot\">Open Permalink {}</span></a>\n",
            html_escape(&href(&format!("/contain/{}/", sc.slug))),
            html_escape(&sc.id),
            html_escape(&sc.primary_rule_id),
            html_escape(&sc.rung0_title),
            html_escape(&sc.rung0_summary),
            icon("arrow-right"),
        ));
    }
    cards.push_str("</div>\n");

    let featured = catalog.scenarios.first().map(|sc| {
        format!(
            "<section class=\"contain-featured\">\n\
<div class=\"eyebrow\">FEATURED SCENARIO &middot; {}</div>\n\
<h2>{}</h2>\n\
<p class=\"muted\">{}</p>\n\
{}{}\
</section>\n",
            html_escape(&sc.id),
            html_escape(&sc.rung0_title),
            html_escape(&sc.rung0_summary),
            render_stage(catalog, sc, "idx"),
            render_xray_and_card(catalog, sc, links, card_png_url),
        )
    });

    let replay_cta = links
        .replay
        .map(|u| {
            format!(
                " <a class=\"btn\" href=\"{}\">Open Offline Receipt Verifier</a>",
                safe_href(u)
            )
        })
        .unwrap_or_default();

    let flow_svg = crate::nx::render_flow(&crate::nx::NxFlow {
        id: "contain-flow",
        aria_label: "Sharbh containment pipeline",
        nodes: &[
            crate::nx::NxFlowNode {
                id: "c-f1",
                eyebrow: "1 · INPUT",
                title: "Untrusted Action",
                sub: "Prompt / shell / diff",
                tone: crate::nx::NxTone::Info,
            },
            crate::nx::NxFlowNode {
                id: "c-f2",
                eyebrow: "2 · POLICY",
                title: "Cedar Forbid Gate",
                sub: "Default-deny invariants",
                tone: crate::nx::NxTone::Warn,
            },
            crate::nx::NxFlowNode {
                id: "c-f3",
                eyebrow: "3 · ISOLATE",
                title: "MicroVM / Worktree",
                sub: "Pinned egress & secrets",
                tone: crate::nx::NxTone::Accent,
            },
            crate::nx::NxFlowNode {
                id: "c-f4",
                eyebrow: "4 · PROOF",
                title: "Signed Receipt",
                sub: "Offline JCS + Ed25519",
                tone: crate::nx::NxTone::Ok,
            },
        ],
    });

    let funnel_replay_btn = links
        .replay
        .map(|u| {
            format!(
                "<a class=\"btn btn-primary\" href=\"{}\">Offline Receipt Verifier</a> ",
                safe_href(u)
            )
        })
        .unwrap_or_default();
    let funnel_studio_btn = links
        .studio
        .map(|u| {
            format!(
                "<a class=\"btn\" href=\"{}\">Developer Proof Studio</a> ",
                html_escape(u)
            )
        })
        .unwrap_or_default();

    format!(
        "<section class=\"contain-hero\">\n\
<div class=\"eyebrow\"><span class=\"status-pill status-pill--info\">Simulated Policy Trace</span> &middot; 0 B JS &middot; 0 B WASM</div>\n\
<h1>Attack vs. Contain</h1>\n\
<p class=\"lead\">Compare an unprotected AI agent (<code>Normal AI Agent</code>) beside Sharbh (<code>Inside Sharbh</code>). Every verdict matches <code>baseline.cedar</code> at build time.</p>\n\
{flow_svg}\
{nav}{replay_cta}\n\
</section>\n\
{cards}\
{}\
<section class=\"card\" aria-label=\"Continue the Proof Funnel\">\n\
<div class=\"eyebrow\">PROOF &amp; INTERACTIVE FUNNEL</div>\n\
<h2>Verify Locally, Inspect Fidelity, and Run Interactive Labs</h2>\n\
<p class=\"muted\">Run <code>srx demo --live --share-url --report ./proof/report.html --card ./proof/card.png</code> for an offline HTML audit report, or run <code>srx demo --lab org-mdm|optical|grammar</code> locally.</p>\n\
<p class=\"btn-row\">{funnel_replay_btn}{funnel_studio_btn}<a class=\"btn\" href=\"{}\">Morph Fidelity Showcase (F0-F4)</a> <a class=\"btn\" href=\"{}\">Interactive Arcade Labs</a></p>\n\
</section>\n\
<section class=\"card\" aria-label=\"PTC v0.2 Checkpoints and Outliner Proofs\">\n\
<div class=\"eyebrow\"><span class=\"status-pill status-pill--info\">Build-Verified Trace &middot; Runs Locally via Cargo / CLI</span> &middot; 0 B JS &middot; 0 B WASM</div>\n\
<h2>PTC v0.2 Checkpoints &amp; Multi-Surface Outliner Proofs</h2>\n\
<p class=\"muted\">Trace runtime seams beyond single-shot Cedar checks. These static records reflect real protocol opcodes and crate APIs without claiming unmeasured production runs.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Surface Seam</th><th>Protocol / Crate Anchor</th><th>Fail-Closed Boundary</th><th>Local Check</th></tr></thead><tbody>\
<tr><td>PTC v0.2 Resume</td><td><code>srx-proto::ptc</code> (<code>0x0330..=0x0339</code>, <code>CMD_PTC_RESUME</code> <code>0x0331</code>)</td><td><code>v0.2.0</code> preview opcode gated by <code>CapFlags::PTC_V2</code>; daemon owns AEAD sealing and rollback handles.</td><td><code>cargo run -p srx -- demo --lab ptc</code></td></tr>\
<tr><td>Outliner Tree</td><td><code>srx-kit</code> (<code>DocsOutline</code>, <code>BlockStack</code>) &amp; <code>srx-editor::outliner</code></td><td>Lossless bullet indent, outdent, and task toggles mount across desktop, tablet, mobile, and TUI panes.</td><td><code>cargo test -p srx-kit</code></td></tr>\
<tr><td>Web SSR Outliner</td><td><code>srx-web</code> (<code>/api/v1/outliner/*</code>, <code>EDITOR_DOCUMENT_CSP</code>)</td><td>Zero-storage SSR pages, SVG embed rejection, and <code>O_NOFOLLOW</code> workspace reads block symlink escapes.</td><td><code>cargo test -p srx-web</code></td></tr>\
</tbody></table></div>\n\
</section>\n\
<p class=\"muted\">Need hardware display fidelity specs (<code>F0</code>&ndash;<code>F4</code>)? Read <a href=\"{}\">Adaptive Fidelity Design</a>. Audit your repository offline with <code>srx scan --path .</code>, preview tighten-only policy baselines with <code>srx init --dry-run</code>, and preview fail-closed agent confinement with <code>srx wrap --dry-run -- claude</code>. Generate signed host containment proofs with <code>srx demo</code> (alias for <code>srx verify drill</code>) per <a href=\"{}\">Containment Proof Design</a>. Review the <a href=\"{}\">90-Second Diligence Brief</a> or run the offline <a href=\"{}\">15-Minute Pilot Kit</a>.</p>\n",
        featured.unwrap_or_default(),
        safe_href(links.showcase),
        safe_href(links.play),
        safe_href(links.morph),
        safe_href(links.proof),
        safe_href(links.diligence),
        safe_href(links.pilot),
    )
}

pub fn render_contain_scenario(
    catalog: &ContainCatalog,
    sc: &ContainScenario,
    href: &dyn Fn(&str) -> String,
    links: &ContainLinks<'_>,
    card_png_url: &str,
) -> String {
    let nav = render_scenario_nav(catalog, Some(&sc.slug), href);
    let prefix = format!("sc-{}", sc.slug);
    format!(
        "<section class=\"contain-hero\">\n\
<div class=\"eyebrow\"><span class=\"status-pill status-pill--info\">Simulated Policy Trace</span> &middot; <code>{}</code> &middot; 0 B JS &middot; 0 B WASM</div>\n\
<h1>{}</h1>\n\
<p class=\"lead\">{}</p>\n\
{nav}\
</section>\n\
{}{}\n",
        html_escape(&sc.id),
        html_escape(&sc.rung0_title),
        html_escape(&sc.rung0_summary),
        render_stage(catalog, sc, &prefix),
        render_xray_and_card(catalog, sc, links, card_png_url),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{ContainControl, ContainStep};

    fn sample_step(label: &str) -> ContainStep {
        ContainStep {
            label: label.to_owned(),
            checkpoint_kind: "git".to_owned(),
            checkpoint_transition: "cp_0 -> cp_1".to_owned(),
            summary: "Summary".to_owned(),
            action: "write".to_owned(),
            resource_type: "File".to_owned(),
            resource_id: "src/lib.rs".to_owned(),
            expected_verdict_label: "Permit".to_owned(),
            expected_policy_ids: vec!["P1".to_owned()],
        }
    }

    #[test]
    fn contain_scenario_sanitizes_dom_ids_download_slug_and_unsafe_href_schemes() {
        let sc = ContainScenario {
            id: "S-1".to_owned(),
            slug: "evil\"><script>alert(1)</script>".to_owned(),
            rung0_title: "Demo".to_owned(),
            rung0_summary: "Desc".to_owned(),
            og_title: "OG".to_owned(),
            og_description: "OGD".to_owned(),
            unprotected_outcome: "Bad".to_owned(),
            undo_summary: "Undo".to_owned(),
            replay_cmd: "srx demo".to_owned(),
            primary_rule_id: "R1".to_owned(),
            beat1: sample_step("B1"),
            beat2: sample_step("B2"),
        };
        let cat = ContainCatalog {
            schema: "v1".to_owned(),
            disclaimer: "Sim".to_owned(),
            normal_control: ContainControl {
                label: "Ctrl".to_owned(),
                summary: "Ctrl sum".to_owned(),
                action: "read".to_owned(),
                resource_type: "File".to_owned(),
                resource_id: "README.md".to_owned(),
                expected_verdict_label: "Permit".to_owned(),
                expected_policy_ids: vec!["P0".to_owned()],
            },
            scenarios: vec![sc.clone()],
        };
        let links = ContainLinks {
            proof: "javascript:alert(1)",
            morph: "//evil.example/x",
            diligence: "/design/diligence/",
            pilot: "data:text/html,hi",
            replay: Some("vbscript:msgbox(1)"),
            studio: Some("/studio/"),
            showcase: "/showcase/",
            play: "/play/",
        };
        let html = render_contain_scenario(&cat, &sc, &|p| p.to_owned(), &links, "javascript:x");
        assert!(!html.contains("<script>"));
        assert!(!html.contains("javascript:"));
        assert!(!html.contains("data:text/html"));
        assert!(!html.contains("//evil.example"));
        assert!(html.contains("href=\"/design/diligence/\""));
    }
}
