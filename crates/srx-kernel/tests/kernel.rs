use serde_json::json;
use srx_kernel::*;
use srx_proto::{PlanEdge, PlanItemId, PlanOp, PlanScalarField};

fn sample_task(key: &str, body: &str, nl: &str) -> Vec<u8> {
    format!(
        "<!-- srx:plan:meta -->{nl}```toml{nl}\
         schema_version = 1{nl}\
         id = \"01948b2a-7c3d-7e80-9a1b-2c3d4e5f6a7b\"{nl}\
         key = \"{key}\"{nl}\
         kind = \"task\"{nl}\
         title = \"Implement <Sugiyama> \\\"layout\\\" & `graph`\"{nl}\
         status = \"todo\"{nl}\
         priority = \"p1\"{nl}\
         epic = \"e-4c8x2q\"{nl}\
         depends_on = []{nl}\
         labels = [\"ui\", \"dag\"]{nl}\
         {nl}\
         [ext]{nl}\
         custom_note = \"keep-me\"{nl}\
         ```{nl}{nl}{body}"
    )
    .into_bytes()
}

#[test]
fn jcs_rfc8785_golden_vectors() {
    let val = json!({
        "b": 1,
        "a": -0.0,
        "\u{1F600}": "emoji",
        "\u{E000}": "bmp-pua",
        "esc": "\"\\\n\t"
    });
    let canonical = match to_jcs(&val) {
        Ok(s) => s,
        Err(e) => panic!("jcs failed: {e}"),
    };
    // UTF-16 code-unit order puts U+1F600 (0xD83D 0xDE00) BEFORE U+E000 (0xE000).
    let expected = "{\"a\":0,\"b\":1,\"esc\":\"\\\"\\\\\\n\\t\",\"\u{1F600}\":\"emoji\",\"\u{E000}\":\"bmp-pua\"}";
    assert_eq!(canonical, expected);

    // RFC 8785 Appendix B / ECMAScript Number::toString float vectors.
    for (input, want) in [
        ("1.0", "1"),
        ("-0.0", "0"),
        ("333333333.33333329", "333333333.3333333"),
        ("1E30", "1e+30"),
        ("4.50", "4.5"),
        ("2e-3", "0.002"),
        ("0.000000000000000000000000001", "1e-27"),
        ("1e20", "100000000000000000000"),
        ("1e21", "1e+21"),
        ("1e-6", "0.000001"),
        ("1e-7", "1e-7"),
        ("5e-324", "5e-324"),
    ] {
        assert_eq!(
            canonicalize_json_str(input),
            Ok(want.to_owned()),
            "RFC 8785 float vector mismatch for {input}"
        );
    }
}

#[test]
fn config_resolver_enforces_tighten_only_and_env_ref_blocks_secrets() {
    let resolver = DefaultConfigResolver;
    // Untrusted repo cannot weaken sandbox, autonomy, egress, or inject URLs.
    assert!(matches!(
        resolver.resolve(
            None,
            None,
            Some(r#"{"sandbox":"Tier3WorktreeOnly"}"#),
            None,
            true
        ),
        Err(KernelError::ConfigWeakenDenied(_))
    ));
    assert!(matches!(
        resolver.resolve(
            None,
            None,
            Some(r#"{"egress":"InternetRelay"}"#),
            None,
            true
        ),
        Err(KernelError::ConfigWeakenDenied(_))
    ));
    assert!(matches!(
        resolver.resolve(
            None,
            None,
            Some(r#"{"llm.base_url":"https://evil.example"}"#),
            None,
            true
        ),
        Err(KernelError::ConfigWeakenDenied(_))
    ));

    // Tightening is permitted.
    let tightened = match resolver.resolve(
        None,
        None,
        Some(r#"{"sandbox":"Tier1MicroVm","autonomy":"Manual"}"#),
        None,
        true,
    ) {
        Ok(a) => a,
        Err(e) => panic!("tighten failed: {e}"),
    };
    assert_eq!(tightened.sandbox, SandboxTier::Tier1MicroVm);
    assert_eq!(tightened.autonomy, AutonomyMode::Manual);

    // KRN-FF-01: plaintext secrets rejected before SQLite write.
    assert!(validate_workspace_env_ref("keychain", "srx.github.token").is_ok());
    assert!(validate_workspace_env_ref("keychain", "sk-proj-secret123").is_err());
    assert!(validate_workspace_env_ref("plaintext", "foo").is_err());

    // Dotted theme.* and fonts.* keys are rejected from untrusted repo configs.
    for key in ["theme.theme", "theme.cvd_safe", "fonts.font_profile"] {
        let payload = format!("{{\"{key}\":\"override\"}}");
        assert!(
            matches!(
                resolver.resolve(None, None, Some(&payload), None, true),
                Err(KernelError::ConfigWeakenDenied(_))
            ),
            "expected dotted key {key} to be rejected"
        );
    }

    // Shared StyleConfig loader suppresses legacy [icons].theme whenever [theme] has any key.
    let suppressed = parse_style_config_layers(
        Some("[theme]\nlocked_cvd_safe = true\n"),
        Some("[theme]\ncvd_safe = false\n\n[icons]\ntheme = \"high-contrast-dark\"\n"),
        Some("[theme]\ntheme = \"light\"\n[fonts]\nfont_profile = \"sharbh-go\"\n"),
    );
    assert_eq!(suppressed.org_mdm_locked_cvd_safe, Some(true));
    assert_eq!(suppressed.user_global_theme, None);
    assert!(!suppressed.legacy_icons_theme_warning);
    assert!(
        suppressed
            .rejected_repo_style_keys
            .contains(&"theme".to_owned())
    );
    assert!(
        suppressed
            .rejected_repo_style_keys
            .contains(&"fonts".to_owned())
    );

    // UserGlobal accepts sharbh-nf, sharbh-nf-mono, and icons.mode = "nerd-font".
    let nf = parse_style_config_layers(
        None,
        Some("[fonts]\nfont_profile = \"sharbh-nf\"\n[icons]\nmode = \"nerd-font\"\n"),
        Some("[icons]\nmode = \"nerd-font\"\n"),
    );
    assert_eq!(nf.font_profile, "sharbh-nf");
    assert!(nf.nerd_font_opt_in);
    assert!(
        nf.rejected_repo_style_keys
            .contains(&"icons.mode".to_owned())
    );

    let nf_mono = parse_style_config_layers(
        None,
        Some("[fonts]\nfont_profile = \"sharbh-nf-mono\"\n"),
        None,
    );
    assert_eq!(nf_mono.font_profile, "sharbh-nf-mono");
    assert!(!nf_mono.nerd_font_opt_in);
}

#[test]
fn plan_engine_enforces_caps_cycles_sanitization_and_crlf_patch() {
    let engine = DefaultPlanEngine;
    let raw_crlf = sample_task("t-7k3m9p", "Raw body line 1\r\nRaw body line 2\r\n", "\r\n");
    let digest = ContentDigest::compute(&raw_crlf);

    let parsed = match engine.parse_meta_slice("t-7k3m9p", &raw_crlf) {
        Ok(p) => p,
        Err(e) => panic!("parse failed: {e}"),
    };
    assert_eq!(parsed.key, "t-7k3m9p");
    assert_eq!(parsed.content_blake3, digest);

    // Mismatched stem and Windows reserved keys rejected.
    assert!(engine.parse_meta_slice("t-other", &raw_crlf).is_err());
    let reserved = sample_task("con", "body", "\n");
    assert!(engine.parse_meta_slice("con", &reserved).is_err());

    // > 8 KiB header rejected.
    let mut huge = b"<!-- srx:plan:meta -->\n```toml\n".to_vec();
    huge.extend(vec![b'a'; 9000]);
    huge.extend_from_slice(b"\n```\n");
    assert!(engine.parse_meta_slice("t-7k3m9p", &huge).is_err());

    // Apply surgical status patch preserving [ext], raw body, and CRLF.
    let op = PlanOp::SetScalarField {
        id: parsed.id,
        field: PlanScalarField::Status,
        value_json: "\"in_progress\"".into(),
    };
    let stale_digest = ContentDigest([0xFF; 32]);
    assert!(engine.apply_plan_op(&raw_crlf, stale_digest, &op).is_err());

    let patched = match engine.apply_plan_op(&raw_crlf, digest, &op) {
        Ok(b) => b,
        Err(e) => panic!("patch failed: {e}"),
    };
    let patched_text = String::from_utf8(patched).unwrap_or_else(|e| panic!("utf8: {e}"));
    assert!(patched_text.contains("status = \"in_progress\""));
    assert!(patched_text.contains("custom_note = \"keep-me\""));
    assert!(patched_text.ends_with("Raw body line 1\r\nRaw body line 2\r\n"));

    // Tarjan SCC cycle quarantine preserves valid node C.
    let mut b = parsed.clone();
    b.id = PlanItemId([2u8; 16]);
    b.key = "t-b".into();
    let mut c = parsed.clone();
    c.id = PlanItemId([3u8; 16]);
    c.key = "t-c".into();
    let edges = vec![
        PlanEdge {
            from: parsed.id,
            to: b.id,
            cycle_conflict: false,
        },
        PlanEdge {
            from: b.id,
            to: parsed.id,
            cycle_conflict: false,
        },
    ];
    let diags = engine.validate_graph(&[parsed.clone(), b.clone(), c.clone()], &edges);
    assert!(
        diags
            .iter()
            .any(|d| d.code == "PLAN_CYCLE" && d.key_or_path == "t-7k3m9p")
    );
    assert!(
        diags
            .iter()
            .any(|d| d.code == "PLAN_CYCLE" && d.key_or_path == "t-b")
    );
    assert!(!diags.iter().any(|d| d.key_or_path == "t-c"));

    // Deterministic README blocks sanitize Mermaid label characters and escape tables.
    let md1 = match engine.render_readme_blocks(&[parsed.clone(), b.clone(), c.clone()], &edges) {
        Ok(s) => s,
        Err(e) => panic!("render1 failed: {e}"),
    };
    let md2 = match engine.render_readme_blocks(&[c, b, parsed], &edges) {
        Ok(s) => s,
        Err(e) => panic!("render2 failed: {e}"),
    };
    assert_eq!(md1, md2);
    assert!(md1.contains("<!-- srx:plan:start:dag -->"));
    assert!(md1.contains("n_t_7k3m9p[\""));
    assert!(!md1.contains("<Sugiyama>"));
}

const DEP_A_ID: PlanItemId = PlanItemId([0xA1; 16]);
const DEP_B_ID: PlanItemId = PlanItemId([0xB2; 16]);
const DEP_A_UUID: &str = "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1";
const DEP_B_UUID: &str = "b2b2b2b2-b2b2-b2b2-b2b2-b2b2b2b2b2b2";

fn dep_task(key: &str, id: &str, depends_on: &str) -> Vec<u8> {
    format!(
        "<!-- srx:plan:meta -->\n```toml\nschema_version = 1\nid = \"{id}\"\nkey = \"{key}\"\n\
         kind = \"task\"\ntitle = \"{key}\"\nstatus = \"todo\"\npriority = \"p1\"\n\
         depends_on = {depends_on}\nlabels = []\n```\n\n# Body {key}\n"
    )
    .into_bytes()
}

fn dep_id_to_key() -> std::collections::BTreeMap<PlanItemId, String> {
    [(DEP_A_ID, "t-a".to_owned()), (DEP_B_ID, "t-b".to_owned())]
        .into_iter()
        .collect()
}

#[test]
fn add_dep_op_resolves_to_key_and_builds_edge() {
    let engine = DefaultPlanEngine;
    let raw_a = dep_task("t-a", DEP_A_UUID, "[]");
    let raw_b = dep_task("t-b", DEP_B_UUID, "[]");
    let id_to_key = dep_id_to_key();
    let op = PlanOp::AddDep {
        id: DEP_B_ID,
        blocker: DEP_A_ID,
    };

    // Stale digest rejected before any edit.
    assert!(apply_dep_op_with_keys(&raw_b, ContentDigest([0xFF; 32]), &op, &id_to_key).is_err());

    let patched = apply_dep_op_with_keys(&raw_b, ContentDigest::compute(&raw_b), &op, &id_to_key)
        .unwrap_or_else(|e| panic!("add dep failed: {e}"));
    assert!(patched.ends_with(b"# Body t-b\n"));

    let a = engine
        .parse_meta_slice("t-a", &raw_a)
        .unwrap_or_else(|e| panic!("parse t-a: {e}"));
    let b = engine
        .parse_meta_slice("t-b", &patched)
        .unwrap_or_else(|e| panic!("parse t-b: {e}"));
    assert_eq!(a.id, DEP_A_ID);
    assert_eq!(b.id, DEP_B_ID);
    assert_eq!(b.depends_on, vec!["t-a".to_owned()]);

    let items = vec![a, b];
    let edges = build_plan_edges(&items);
    assert_eq!(
        edges,
        vec![PlanEdge {
            from: DEP_A_ID,
            to: DEP_B_ID,
            cycle_conflict: false,
        }]
    );
    let diags = engine.validate_graph(&items, &edges);
    assert!(
        !diags.iter().any(|d| d.code == "PLAN_UNRESOLVED_EDGE"),
        "unexpected diagnostics: {diags:?}"
    );

    // A second add is idempotent.
    let again = apply_dep_op_with_keys(&patched, ContentDigest::compute(&patched), &op, &id_to_key)
        .unwrap_or_else(|e| panic!("second add failed: {e}"));
    assert_eq!(again, patched);
}

#[test]
fn remove_dep_op_removes_the_key() {
    let engine = DefaultPlanEngine;
    let raw_b = dep_task("t-b", DEP_B_UUID, "[\"t-a\", \"t-c\"]");
    let id_to_key = dep_id_to_key();
    let op = PlanOp::RemoveDep {
        id: DEP_B_ID,
        blocker: DEP_A_ID,
    };

    let patched = apply_dep_op_with_keys(&raw_b, ContentDigest::compute(&raw_b), &op, &id_to_key)
        .unwrap_or_else(|e| panic!("remove dep failed: {e}"));
    let b = engine
        .parse_meta_slice("t-b", &patched)
        .unwrap_or_else(|e| panic!("parse t-b: {e}"));
    assert_eq!(b.depends_on, vec!["t-c".to_owned()]);
    assert!(patched.ends_with(b"# Body t-b\n"));
}

#[test]
fn dep_op_with_unknown_blocker_is_rejected() {
    let ghost = PlanItemId([0xC3; 16]);
    let raw_b = dep_task("t-b", DEP_B_UUID, "[]");
    let digest = ContentDigest::compute(&raw_b);
    let id_to_key = dep_id_to_key();

    let ops = [
        PlanOp::AddDep {
            id: DEP_B_ID,
            blocker: ghost,
        },
        PlanOp::RemoveDep {
            id: DEP_B_ID,
            blocker: ghost,
        },
    ];
    for op in &ops {
        let err = match apply_dep_op_with_keys(&raw_b, digest, op, &id_to_key) {
            Ok(_) => panic!("unknown blocker accepted for {op:?}"),
            Err(e) => e,
        };
        assert_eq!(err, PlanDepError::UnresolvedBlocker(ghost));
        let message = err.to_string();
        assert!(
            message.contains("c3c3c3c3-c3c3-c3c3-c3c3-c3c3c3c3c3c3"),
            "message lacks the blocker uuid: {message}"
        );
    }

    // Non-dependency ops never enter the key-resolving path.
    let scalar = PlanOp::SetScalarField {
        id: DEP_B_ID,
        field: PlanScalarField::Status,
        value_json: "\"done\"".into(),
    };
    assert!(matches!(
        apply_dep_op_with_keys(&raw_b, digest, &scalar, &id_to_key),
        Err(PlanDepError::Kernel(KernelError::PlanInvalid(_)))
    ));
}

#[test]
fn apply_plan_op_rejects_raw_dep_ops() {
    let engine = DefaultPlanEngine;
    let raw_b = dep_task("t-b", DEP_B_UUID, "[\"t-a\"]");
    let digest = ContentDigest::compute(&raw_b);

    let ops = [
        PlanOp::AddDep {
            id: DEP_B_ID,
            blocker: DEP_A_ID,
        },
        PlanOp::RemoveDep {
            id: DEP_B_ID,
            blocker: DEP_A_ID,
        },
    ];
    for op in &ops {
        assert!(
            matches!(
                engine.apply_plan_op(&raw_b, digest, op),
                Err(KernelError::PlanInvalid(_))
            ),
            "apply_plan_op accepted {op:?}"
        );
    }
}

#[test]
fn report_engine_redacts_paths_builds_offline_bundle_and_metadata_only_audit() {
    use srx_policy::LinearSecretMatcher;
    use srx_proto::ProtoVersion;
    use uuid::Uuid;

    let matcher = LinearSecretMatcher::new();
    let ctx = PathRedactionContext {
        repo_root: Some("/Users/alice/Knowledge/sharbh".to_owned()),
        home_dir: Some("/Users/alice".to_owned()),
    };
    let draft = ReportDraft {
        schema_version: ProtoVersion::CURRENT,
        kind: ReportKind::Bug,
        surface: SurfaceKind::Cli,
        symptom_kind: Some(ReportSymptomKind::WrongResult),
        title: "[bug]: secret-title-token in /Users/alice/Knowledge/sharbh".to_owned(),
        rendered_body:
            "trace in /Users/alice/Knowledge/sharbh/src/main.rs and /Users/alice/.config".to_owned(),
        crate_scope: Some("srx-kernel".to_owned()),
        labels: vec!["bug".to_owned()],
    };

    let (sanitized, validated) = match ReportEngine::validate_and_redact(&draft, &ctx, &matcher) {
        Ok(v) => v,
        Err(e) => panic!("validate_and_redact failed: {e}"),
    };
    assert_eq!(validated.redaction_count, 3);
    assert!(sanitized.title.contains("<REPO>"));
    assert!(sanitized.rendered_body.contains("<REPO>/src/main.rs"));
    assert!(sanitized.rendered_body.contains("<HOME>/.config"));

    // AirgapLocal blocks online submission, while offline bundle succeeds with matching digest.
    let sha = validated.body_sha256;
    assert_eq!(
        ReportEngine::authorize_online(&draft, &sha, EgressTier::AirgapLocal, &ctx, &matcher).err(),
        Some(ReportPolicyError::AirgapEgressBlocked)
    );
    let stale = Sha256Digest([0x55; 32]);
    assert!(matches!(
        ReportEngine::build_offline_bundle(&draft, &stale, &ctx, &matcher),
        Err(ReportKernelError::Policy(ReportPolicyError::DigestMismatch))
    ));
    let bundle = match ReportEngine::build_offline_bundle(&draft, &sha, &ctx, &matcher) {
        Ok(b) => b,
        Err(e) => panic!("build_offline_bundle failed: {e}"),
    };
    assert!(bundle.filename_stem.starts_with("report-"));
    assert!(bundle.markdown.contains("<REPO>/src/main.rs"));
    assert!(bundle.json_jcs.contains("\"redaction_count\":3"));
    assert_eq!(
        bundle.receipt.offline_bundle_path.as_deref(),
        Some(format!("{}.md", bundle.filename_stem).as_str())
    );
    let files = bundle.files();
    assert_eq!(files[0].0, format!("{}.md", bundle.filename_stem));
    assert_eq!(files[0].1, bundle.markdown.as_bytes());
    assert_eq!(files[1].0, format!("{}.json", bundle.filename_stem));
    assert_eq!(files[1].1, bundle.json_jcs.as_bytes());

    // Secret canary fails closed.
    let mut leaky = draft.clone();
    leaky.rendered_body = "key ghp_1234567890abcdef123456".to_owned();
    assert!(matches!(
        ReportEngine::validate_and_redact(&leaky, &ctx, &matcher),
        Err(ReportPolicyError::SecretDetected { .. })
    ));

    // INV-GUI-09: Audit outbox entry carries metadata only (zero raw title or body).
    let entry = match ReportEngine::build_audit_entry(
        OutboxSeq(1),
        Uuid::now_v7(),
        "sarvex",
        &sanitized,
        &validated,
        &bundle.receipt,
        1_000,
    ) {
        Ok(e) => e,
        Err(e) => panic!("build_audit_entry failed: {e}"),
    };
    assert_eq!(entry.category, AuditCategory::PolicyDecision);
    assert!(entry.payload_jcs.contains("\"event\":\"report_handled\""));
    assert!(entry.payload_jcs.contains(&sha256_lower_hex(&sha)));
    assert!(!entry.payload_jcs.contains("secret-title-token"));
    assert!(!entry.payload_jcs.contains("src/main.rs"));
}

#[test]
fn inv_surf_02_repo_layer_rejects_chrome_style_and_motion_relaxation() {
    use srx_kernel::{ConfigResolver, DefaultConfigResolver};
    let resolver = DefaultConfigResolver;
    let denied_payloads = [
        r#"{"theme":{"theme":"light"}}"#,
        r#"{"fonts":{"font_profile":"sharbh-go"}}"#,
        r#"{"surface":{"profile":"full","shader":"custom"}}"#,
        r#"{"ui":{"blur":true}}"#,
        r#"{"icons.theme":"hc-dark"}"#,
        r#"{"icons.mode":"nerd-font"}"#,
        r#"{"icons.reduced_motion":"never"}"#,
    ];
    for payload in denied_payloads {
        let res = resolver.resolve(None, None, Some(payload), None, true);
        assert!(res.is_err(), "expected repo layer to reject {payload}");
        let user_ok = resolver.resolve(None, None, None, Some(payload), false);
        assert!(user_ok.is_ok(), "expected user layer to permit {payload}");
        let cli_ok = resolver.resolve(None, Some(payload), None, None, false);
        assert!(cli_ok.is_ok(), "expected cli layer to permit {payload}");
    }
}

#[test]
fn surface_config_layers_enforce_mdm_tighten_only_and_reject_repo_keys() {
    use srx_kernel::{parse_style_config_layers, parse_surface_config_layers, toml_to_jcs};

    let mdm = "[surface]\nmax_fidelity = \"balanced\"\n";
    let user_high = "[surface]\nprofile = \"full\"\nlevel_pct = 80\nbackdrop_mode = \"opaque\"\nmax_refresh_hz = 240\n";
    let repo = "[surface]\nprofile = \"full\"\nshader = \"custom\"\n[ui]\nblur = true\n";

    let cfg = parse_surface_config_layers(Some(mdm), Some(user_high), Some(repo));
    assert_eq!(cfg.profile, "balanced");
    assert_eq!(cfg.level_pct, Some(80));
    assert_eq!(cfg.backdrop_mode, "opaque");
    assert_eq!(cfg.max_refresh_hz, Some(240));
    assert_eq!(cfg.org_mdm_max_fidelity.as_deref(), Some("balanced"));
    assert!(
        cfg.rejected_repo_surface_keys
            .iter()
            .any(|k| k == "surface.profile")
    );
    assert!(
        cfg.rejected_repo_surface_keys
            .iter()
            .any(|k| k == "surface.shader")
    );
    assert!(
        cfg.rejected_repo_surface_keys
            .iter()
            .any(|k| k == "ui.blur")
    );

    // MDM tighten-only must never loosen a lower user profile.
    let user_low = "[surface]\nprofile = \"flat\"\nlevel_pct = 150\nbackdrop_mode = \"invalid\"\nmax_refresh_hz = 0\n";
    let low_cfg = parse_surface_config_layers(Some(mdm), Some(user_low), None);
    assert_eq!(low_cfg.profile, "flat");
    assert_eq!(low_cfg.level_pct, None);
    assert_eq!(low_cfg.backdrop_mode, "auto");
    assert_eq!(low_cfg.max_refresh_hz, None);

    // parse_style_config_layers also records rejected [surface] and [ui] repo tables.
    let style = parse_style_config_layers(None, None, Some(repo));
    assert!(
        style
            .rejected_repo_style_keys
            .iter()
            .any(|k| k == "surface")
    );
    assert!(style.rejected_repo_style_keys.iter().any(|k| k == "ui"));

    // toml_to_jcs deterministically includes [surface].
    let jcs = toml_to_jcs(user_high).unwrap_or_else(|e| panic!("toml_to_jcs: {e}"));
    assert!(jcs.contains("\"surface\""));
    assert!(jcs.contains("\"backdrop_mode\":\"opaque\""));
}

fn make_plan_item(
    id_byte: u8,
    key: &str,
    title: &str,
    deps: &[&str],
) -> srx_proto::PlanItemSummary {
    use srx_proto::{
        PlanItemId, PlanItemSummary, PlanKind, PlanPriority, PlanStatus, Sha256Digest,
    };
    PlanItemSummary {
        schema_version: 1,
        id: PlanItemId([id_byte; 16]),
        key: key.to_owned(),
        kind: PlanKind::Task,
        title: title.to_owned(),
        git_status: PlanStatus::Todo,
        priority: PlanPriority::P1,
        epic: Some("e-core".to_owned()),
        depends_on: deps.iter().map(|d| (*d).to_owned()).collect(),
        labels: Vec::new(),
        frontmatter_sha256: Sha256Digest([id_byte; 32]),
        content_blake3: ContentDigest([id_byte; 32]),
    }
}

#[test]
fn build_plan_edges_resolves_blocker_to_dependent_and_detects_cycles() {
    let a = make_plan_item(1, "t-a", "Task A", &[]);
    let b = make_plan_item(2, "t-b", "Task B", &["t-a", "t-a", "t-missing"]);
    let items = vec![a.clone(), b.clone()];
    let edges = build_plan_edges(&items);
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].from, a.id);
    assert_eq!(edges[0].to, b.id);

    let diags = DefaultPlanEngine.validate_graph(&items, &edges);
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].code, "PLAN_UNRESOLVED_EDGE");

    // Real self-loop is preserved and flagged as PLAN_CYCLE.
    let s = make_plan_item(3, "t-self", "Self", &["t-self"]);
    let self_edges = build_plan_edges(std::slice::from_ref(&s));
    assert_eq!(self_edges.len(), 1);
    let self_diags = DefaultPlanEngine.validate_graph(&[s], &self_edges);
    assert!(self_diags.iter().any(|d| d.code == "PLAN_CYCLE"));

    // Duplicate UUID across distinct keys does not produce a spurious self-loop edge.
    let d1 = make_plan_item(9, "t-d1", "Dup 1", &[]);
    let d2 = make_plan_item(9, "t-d2", "Dup 2", &["t-d1"]);
    let dup_edges = build_plan_edges(&[d1, d2]);
    assert!(
        dup_edges.is_empty(),
        "unexpected spurious edge: {dup_edges:?}"
    );
}

#[test]
fn sync_readme_guarded_blocks_preserves_prose_fences_crlf_and_rejects_malformed_markers() {
    let a = make_plan_item(1, "t-a", "Task A", &[]);
    let b = make_plan_item(2, "t-b", "Task B", &["t-a"]);
    let items = vec![a, b];
    let edges = build_plan_edges(&items);

    // Creation from None produces all 4 blocks and real edges.
    let created = sync_readme_guarded_blocks(None, &items, &edges)
        .unwrap_or_else(|e| panic!("sync None failed: {e}"));
    assert!(created.contains("n_t_a --> n_t_b"));
    assert!(created.contains("Total items: 2"));

    // Preserves custom prose, tilde/4-backtick fenced literal markers, and CRLF line endings.
    let crlf_template = "# Custom\r\n\r\n````markdown\r\n<!-- srx:plan:start:dag -->\r\nfake\r\n<!-- srx:plan:end:dag -->\r\n````\r\n\r\n~~~md\r\n<!-- srx:plan:start:summary -->\r\n~~~\r\n\r\n<!-- srx:plan:start:summary -->\r\nstale\r\n<!-- srx:plan:end:summary -->\r\n\r\n<!-- srx:plan:start:dag -->\r\n```mermaid\r\nbroken fence\r\n<!-- srx:plan:end:dag -->\r\n\r\n<!-- srx:plan:start:kanban -->\r\n<!-- srx:plan:end:kanban -->\r\n\r\n<!-- srx:plan:start:epics -->\r\n<!-- srx:plan:end:epics -->\r\n";
    let synced = sync_readme_guarded_blocks(Some(crlf_template), &items, &edges)
        .unwrap_or_else(|e| panic!("sync Some failed: {e}"));
    assert!(synced.contains("# Custom\r\n"));
    assert!(synced.contains("fake\r\n"));
    assert!(synced.contains("Total items: 2\r\n"));
    assert!(synced.contains("n_t_a --> n_t_b\r\n"));
    assert!(!synced.contains("stale"));
    assert!(!synced.contains("broken fence"));

    // Byte-idempotent on second pass.
    let synced2 = sync_readme_guarded_blocks(Some(&synced), &items, &edges)
        .unwrap_or_else(|e| panic!("sync idempotency failed: {e}"));
    assert_eq!(synced, synced2);

    // Malformed markers fail closed.
    let malformed_cases = [
        "<!-- srx:plan:start:unknown -->\n<!-- srx:plan:end:unknown -->\n",
        "<!-- srx:plan:start:summary -->\nunclosed\n",
        "<!-- srx:plan:end:summary -->\n",
        "<!-- srx:plan:start:summary -->\n<!-- srx:plan:end:dag -->\n",
        "<!-- srx:plan:start:summary -->\n<!-- srx:plan:end:summary -->\n<!-- srx:plan:start:summary -->\n<!-- srx:plan:end:summary -->\n",
        "<!-- srx:plan:start:summary -->\n<!-- srx:plan:end:summary -->\n", // missing dag/kanban/epics
    ];
    for case in malformed_cases {
        assert!(
            sync_readme_guarded_blocks(Some(case), &items, &edges).is_err(),
            "expected error for malformed case: {case:?}"
        );
    }

    // Epic key with marker breakout is rejected by parse_meta_slice.
    let bad_epic = b"<!-- srx:plan:meta -->\n```toml\nschema_version = 1\nid = \"01948b2a-7c3d-7e80-9a1b-000000000099\"\nkey = \"t-bad-epic\"\nkind = \"task\"\ntitle = \"Bad Epic\"\nstatus = \"todo\"\npriority = \"p1\"\nepic = \"e-x\\n<!-- srx:plan:end:epics -->\"\n```\n";
    assert!(
        DefaultPlanEngine
            .parse_meta_slice("t-bad-epic", bad_epic)
            .is_err()
    );

    // Nested array [ext] config-weaken bypass is rejected.
    let nested_ext = b"<!-- srx:plan:meta -->\n```toml\nschema_version = 1\nid = \"01948b2a-7c3d-7e80-9a1b-000000000098\"\nkey = \"t-nested\"\nkind = \"task\"\ntitle = \"Nested\"\nstatus = \"todo\"\npriority = \"p1\"\n\n[ext]\nitems = [[{ sandbox = \"off\" }]]\n```\n";
    assert!(matches!(
        DefaultPlanEngine.parse_meta_slice("t-nested", nested_ext),
        Err(KernelError::ConfigWeakenDenied(_))
    ));
}

#[test]
fn report_hardening_hex_boundaries_bundle_fields_and_audit_guards() {
    use srx_policy::LinearSecretMatcher;
    use srx_proto::{ProtoVersion, ScrubStatus};
    use uuid::Uuid;

    // parse_sha256_hex round-trip, uppercase hex, and strict rejection.
    let digest = Sha256Digest([0xab; 32]);
    let lower = sha256_lower_hex(&digest);
    assert_eq!(parse_sha256_hex(&lower), Some(digest));
    assert_eq!(parse_sha256_hex(&lower.to_ascii_uppercase()), Some(digest));
    for bad in [
        "",
        "abcd",
        &lower[..63],
        &format!("{lower}0"),
        &format!("0x{}", &lower[..62]),
        &format!(" {lower}"),
        &format!("z{}", &lower[1..]),
    ] {
        assert_eq!(parse_sha256_hex(bad), None, "expected reject for {bad:?}");
    }

    // Trailing slash trimming and segment-boundary matching.
    let ctx = PathRedactionContext {
        repo_root: Some("/Users/alice/repo/".to_owned()),
        home_dir: Some("/Users/alice/".to_owned()),
    };
    let draft = ReportDraft {
        schema_version: ProtoVersion::CURRENT,
        kind: ReportKind::Bug,
        surface: SurfaceKind::Cli,
        symptom_kind: Some(ReportSymptomKind::Crash),
        title: "Path test".to_owned(),
        rendered_body:
            "a=/Users/alice/repo/src/lib.rs b=/Users/alice/repo-other/main.rs c=/mnt/Users/alice/x"
                .to_owned(),
        crate_scope: Some("srx-kernel".to_owned()),
        labels: vec!["bug".to_owned()],
    };
    let matcher = LinearSecretMatcher::new();
    let (sanitized, validated) = ReportEngine::validate_and_redact(&draft, &ctx, &matcher)
        .unwrap_or_else(|e| panic!("validate_and_redact failed: {e}"));
    assert!(sanitized.rendered_body.contains("a=<REPO>/src/lib.rs"));
    assert!(
        sanitized
            .rendered_body
            .contains("b=<HOME>/repo-other/main.rs")
    );
    assert!(sanitized.rendered_body.contains("c=/mnt/Users/alice/x"));
    assert!(!sanitized.rendered_body.contains("<REPO>-other"));

    // Offline bundle JSON includes crate_scope and symptom_kind.
    let bundle = ReportEngine::build_offline_bundle(&draft, &validated.body_sha256, &ctx, &matcher)
        .unwrap_or_else(|e| panic!("bundle failed: {e}"));
    let parsed: serde_json::Value =
        serde_json::from_str(&bundle.json_jcs).unwrap_or_else(|e| panic!("json failed: {e}"));
    assert_eq!(parsed["crate_scope"], "srx-kernel");
    assert_eq!(parsed["symptom_kind"], "crash");

    // INV-GUI-09 build_audit_entry guards.
    let event_id = Uuid::now_v7();
    let mut dirty = validated.clone();
    dirty.scrub_status = ScrubStatus::SecretDetected;
    assert!(matches!(
        ReportEngine::build_audit_entry(
            OutboxSeq(0),
            event_id,
            "srx:cli",
            &sanitized,
            &dirty,
            &bundle.receipt,
            10,
        ),
        Err(KernelError::PolicyDenied(_))
    ));

    let mut wrong_digest = bundle.receipt.clone();
    wrong_digest.confirmed_body_sha256 = Sha256Digest([0x11; 32]);
    assert!(matches!(
        ReportEngine::build_audit_entry(
            OutboxSeq(0),
            event_id,
            "srx:cli",
            &sanitized,
            &validated,
            &wrong_digest,
            10,
        ),
        Err(KernelError::PolicyDenied(_))
    ));

    for bad_path in ["/abs/report.md", "../report.md", "sub/report.md", ".", ""] {
        let mut r = bundle.receipt.clone();
        r.offline_bundle_path = Some(bad_path.to_owned());
        assert!(
            matches!(
                ReportEngine::build_audit_entry(
                    OutboxSeq(0),
                    event_id,
                    "srx:cli",
                    &sanitized,
                    &validated,
                    &r,
                    10,
                ),
                Err(KernelError::PolicyDenied(_))
            ),
            "expected reject for bundle path {bad_path:?}"
        );
    }

    for bad_url in [
        "http://example.com/issue/1",
        "https://",
        "https:///issue/1",
        "https://user@example.com/issue/1",
        "https://example.com/issue/1?tok=abc",
        "https://example.com/issue/1#frag",
        "https://example.com/%40user",
        "https://example.com\\path",
    ] {
        let mut r = bundle.receipt.clone();
        r.issue_url = Some(bad_url.to_owned());
        assert!(
            matches!(
                ReportEngine::build_audit_entry(
                    OutboxSeq(0),
                    event_id,
                    "srx:cli",
                    &sanitized,
                    &validated,
                    &r,
                    10,
                ),
                Err(KernelError::PolicyDenied(_))
            ),
            "expected reject for issue_url {bad_url:?}"
        );
    }

    let mut wrong_kind = bundle.receipt.clone();
    wrong_kind.kind = ReportKind::Feature;
    assert!(matches!(
        ReportEngine::build_audit_entry(
            OutboxSeq(0),
            event_id,
            "srx:cli",
            &sanitized,
            &validated,
            &wrong_kind,
            10,
        ),
        Err(KernelError::PolicyDenied(_))
    ));

    for bad_actor in ["", "bad/actor", "bad\\actor", "bad actor"] {
        assert!(
            matches!(
                ReportEngine::build_audit_entry(
                    OutboxSeq(0),
                    event_id,
                    bad_actor,
                    &sanitized,
                    &validated,
                    &bundle.receipt,
                    10,
                ),
                Err(KernelError::PolicyDenied(_))
            ),
            "expected reject for actor {bad_actor:?}"
        );
    }
}

#[test]
fn v_swm_05_plan_proposal_batch_cycles_globs_and_edit_revalidation() {
    use srx_proto::{PlanKind, PlanPriority, PlanProposalBatch, PlanProposalEntry};
    use std::collections::BTreeMap;

    let engine = DefaultPlanEngine;
    let id_a = PlanItemId([0x10; 16]);
    let id_b = PlanItemId([0x20; 16]);

    // 2-node cycle rejected.
    let cyclic_entries = vec![
        PlanProposalEntry {
            expected_blake3: None,
            op: PlanOp::CreateTask {
                id: id_a,
                key: "t-a".into(),
                kind: PlanKind::Task,
                title: "Task A".into(),
                priority: Some(PlanPriority::P1),
                epic: None,
                depends_on: vec!["t-b".into()],
                labels: vec![],
                body_cas: None,
            },
        },
        PlanProposalEntry {
            expected_blake3: None,
            op: PlanOp::CreateTask {
                id: id_b,
                key: "t-b".into(),
                kind: PlanKind::Task,
                title: "Task B".into(),
                priority: Some(PlanPriority::P1),
                epic: None,
                depends_on: vec!["t-a".into()],
                labels: vec![],
                body_cas: None,
            },
        },
    ];
    let cyclic_hash = DefaultPlanEngine::compute_bundle_blake3(&cyclic_entries, &[])
        .unwrap_or_else(|e| panic!("hash failed: {e}"));
    let cyclic_batch = PlanProposalBatch {
        entries: cyclic_entries.clone(),
        tainted_sources: vec![],
        bundle_blake3: cyclic_hash,
    };
    let errs = engine
        .validate_proposal_batch(&cyclic_batch, &[], &BTreeMap::new())
        .err()
        .unwrap_or_default();
    assert!(errs.iter().any(|c| c.code == "PLAN_CYCLE"));

    // Clean ordered batch passes with overlapping globs because t-b depends on t-a.
    let clean_entries = vec![
        PlanProposalEntry {
            expected_blake3: None,
            op: PlanOp::CreateTask {
                id: id_a,
                key: "t-a".into(),
                kind: PlanKind::Task,
                title: "Task A".into(),
                priority: Some(PlanPriority::P1),
                epic: None,
                depends_on: vec![],
                labels: vec![],
                body_cas: None,
            },
        },
        PlanProposalEntry {
            expected_blake3: None,
            op: PlanOp::CreateTask {
                id: id_b,
                key: "t-b".into(),
                kind: PlanKind::Task,
                title: "Task B".into(),
                priority: Some(PlanPriority::P1),
                epic: None,
                depends_on: vec!["t-a".into()],
                labels: vec![],
                body_cas: None,
            },
        },
    ];
    let mut globs = BTreeMap::new();
    globs.insert(
        "t-a".to_owned(),
        vec!["crates/srx-kernel/src/*.rs".to_owned()],
    );
    globs.insert(
        "t-b".to_owned(),
        vec!["crates/srx-kernel/src/plan.rs".to_owned()],
    );
    let rebuilt = engine
        .rebuild_after_edit(clean_entries.clone(), vec![], &[], &globs)
        .unwrap_or_else(|e| panic!("rebuilt should pass: {e:?}"));

    // Stale bundle_blake3 fails closed.
    let mut stale = rebuilt.clone();
    stale.bundle_blake3 = ContentDigest([0x99; 32]);
    let stale_errs = engine
        .validate_proposal_batch(&stale, &[], &globs)
        .err()
        .unwrap_or_default();
    assert!(stale_errs.iter().any(|c| c.code == "PLAN_STALE_BUNDLE"));

    // Removing depends_on between overlapping globs triggers PLAN_GLOB_OVERLAP on edit revalidation.
    let mut unordered = clean_entries.clone();
    if let PlanOp::CreateTask { depends_on, .. } = &mut unordered[1].op {
        depends_on.clear();
    }
    let glob_errs = engine
        .rebuild_after_edit(unordered, vec![], &[], &globs)
        .err()
        .unwrap_or_default();
    assert!(glob_errs.iter().any(|c| c.code == "PLAN_GLOB_OVERLAP"));

    // Secret material inside title is rejected by LinearSecretMatcher.
    let mut leaky = clean_entries;
    if let PlanOp::CreateTask { title, .. } = &mut leaky[0].op {
        *title = "Leak ghp_1234567890abcdef123456".into();
    }
    let secret_errs = engine
        .rebuild_after_edit(leaky, vec![], &[], &BTreeMap::new())
        .err()
        .unwrap_or_default();
    assert!(secret_errs.iter().any(|c| c.code == "PLAN_SECRET_DETECTED"));

    // Synthetic NodeKind::Plan node advances generation up to MAX_LOOP_GENERATIONS.
    let mut node = new_synthetic_plan_node(
        TaskId(uuid::Uuid::now_v7()),
        CampaignId(uuid::Uuid::now_v7()),
        ChangeId([1u8; 16]),
        Sha256Digest([2u8; 32]),
        3,
        10,
    );
    assert_eq!(node.kind, NodeKind::Plan);
    assert_eq!(node.generation, Generation(1));
    node.attempt = 2;
    assert_eq!(advance_loop_generation(&mut node, 20), Ok(Generation(2)));
    assert_eq!(node.attempt, 0);
    node.generation = Generation(MAX_LOOP_GENERATIONS);
    assert!(advance_loop_generation(&mut node, 30).is_err());
}

#[test]
fn v_swm_06_user_global_config_aliases_presets_and_repo_rejection() {
    use std::collections::BTreeMap;

    let resolver = DefaultConfigResolver;
    // Repo layer rejects active_preset, aliases, presets, roles, and unknown fields.
    for payload in [
        r#"{"active_preset":"fast"}"#,
        r#"{"aliases":{"hp":"/hyperplan"}}"#,
        r#"{"presets":{"fast":{"primary":"local/qwen"}}}"#,
        r#"{"roles":{"observer":true}}"#,
        r#"{"unexpected_field":1}"#,
    ] {
        assert!(
            matches!(
                resolver.resolve(None, None, Some(payload), None, true),
                Err(KernelError::ConfigWeakenDenied(_))
            ),
            "expected ConfigWeakenDenied for {payload}"
        );
    }

    // Valid UserGlobal alias expansion works, respects OrgMdm lock, and permits depth == 1.
    let mut aliases = BTreeMap::new();
    aliases.insert("hp".to_owned(), "/hyperplan --dry-run".to_owned());
    aliases.insert("hp2".to_owned(), "/hp --json".to_owned());
    let mut presets = BTreeMap::new();
    presets.insert(
        "local".to_owned(),
        ModelPresetProfile {
            primary: "local/qwen3-coder".to_owned(),
            rotation: vec!["local/llama4".to_owned()],
            max_cost_micro_usd: Some(0),
        },
    );
    let cfg = UserGlobalSwarmConfig {
        active_preset: Some("local".to_owned()),
        aliases,
        presets,
        roles: SwarmRoleToggles::default(),
        org_locked_aliases: false,
    };
    assert!(validate_user_global_swarm_config(&cfg).is_ok());
    assert!(!cfg.roles.observer);
    assert!(!cfg.roles.council);
    assert_eq!(
        expand_user_alias("/hp2 auth", &cfg, false),
        Ok(Some((
            "hp2".to_owned(),
            "/hyperplan --dry-run --json auth".to_owned()
        )))
    );
    assert!(matches!(
        expand_user_alias("/hp", &cfg, true),
        Err(KernelError::ConfigWeakenDenied(_))
    ));

    // Privilege flags in aliases rejected.
    for bad_flag in [
        "/hyperplan --sandbox=Tier3WorktreeOnly",
        "/hyperplan --autonomy DarkFactory",
        "/hyperplan --egress InternetRelay",
        "/hyperplan --tier3-override",
    ] {
        let mut bad = cfg.clone();
        bad.aliases.insert("bad".to_owned(), bad_flag.to_owned());
        assert!(
            matches!(
                validate_user_global_swarm_config(&bad),
                Err(KernelError::ConfigWeakenDenied(_))
            ),
            "expected reject for {bad_flag}"
        );
    }

    // Reserved command shadowing rejected.
    let mut reserved = cfg.clone();
    reserved
        .aliases
        .insert("hyperplan".to_owned(), "/map".to_owned());
    assert!(validate_user_global_swarm_config(&reserved).is_err());

    // Depth > 1 and cycles rejected.
    let mut deep = cfg.clone();
    deep.aliases.insert("hp3".to_owned(), "/hp2".to_owned());
    assert!(validate_user_global_swarm_config(&deep).is_err());

    let mut cyc = cfg.clone();
    cyc.aliases.insert("a".to_owned(), "/b".to_owned());
    cyc.aliases.insert("b".to_owned(), "/a".to_owned());
    assert!(validate_user_global_swarm_config(&cyc).is_err());
}

#[test]
fn ff135_ff136_work_dag_planner_concurrency_attempts_and_preset_switching() {
    use srx_proto::{WorkDispatchManifest, WorkTaskSpec};
    use std::collections::BTreeMap;

    // Concurrency cap formula max(1, min(3, free_ram_gb / 4)) and < 4 GB warning.
    assert_eq!(compute_work_concurrency_cap(0), (1, true));
    assert_eq!(compute_work_concurrency_cap(3), (1, true));
    assert_eq!(compute_work_concurrency_cap(4), (1, false));
    assert_eq!(compute_work_concurrency_cap(8), (2, false));
    assert_eq!(compute_work_concurrency_cap(16), (3, false));
    assert_eq!(compute_work_concurrency_cap(64), (3, false));

    // Inner attempt cap enforces WORK_ATTEMPT_CAP (3).
    let mut node = new_synthetic_plan_node(
        TaskId(uuid::Uuid::now_v7()),
        CampaignId(uuid::Uuid::now_v7()),
        ChangeId([9u8; 16]),
        Sha256Digest([8u8; 32]),
        WORK_ATTEMPT_CAP,
        1,
    );
    assert_eq!(advance_inner_attempt(&mut node, 2), Ok(1));
    assert_eq!(advance_inner_attempt(&mut node, 3), Ok(2));
    assert_eq!(advance_inner_attempt(&mut node, 4), Ok(3));
    assert!(matches!(
        advance_inner_attempt(&mut node, 5),
        Err(KernelError::PolicyDenied(_))
    ));

    // Valid multi-wave manifest with ordered glob overlap passes.
    let valid = WorkDispatchManifest {
        epic_key: "e-swarm".to_owned(),
        tasks: vec![
            WorkTaskSpec {
                key: "t-core".to_owned(),
                depends_on: vec![],
                owned_globs: vec!["crates/srx-kernel/src/**".to_owned()],
                verify_cmd: "cargo test -p srx-kernel".to_owned(),
            },
            WorkTaskSpec {
                key: "t-ui".to_owned(),
                depends_on: vec![],
                owned_globs: vec!["crates/srx-ui/src/**".to_owned()],
                verify_cmd: "cargo test -p srx-ui".to_owned(),
            },
            WorkTaskSpec {
                key: "t-core-follow".to_owned(),
                depends_on: vec!["t-core".to_owned()],
                owned_globs: vec!["crates/srx-kernel/src/dag.rs".to_owned()],
                verify_cmd: "cargo test -p srx-kernel".to_owned(),
            },
        ],
        max_concurrency: 2,
        budget_micro_usd: 1_000_000,
    };
    let waves = WorkDagPlanner::validate_manifest(&valid)
        .unwrap_or_else(|e| panic!("expected valid manifest: {e}"));
    assert_eq!(
        waves,
        vec![
            vec!["t-core".to_owned(), "t-ui".to_owned()],
            vec!["t-core-follow".to_owned()],
        ]
    );

    // Concurrent glob overlap rejected.
    let mut overlap = valid.clone();
    overlap.tasks[2].depends_on.clear();
    assert!(WorkDagPlanner::validate_manifest(&overlap).is_err());

    // Cycle rejected.
    let mut cyclic = valid.clone();
    cyclic.tasks[0].depends_on = vec!["t-core-follow".to_owned()];
    assert!(WorkDagPlanner::validate_manifest(&cyclic).is_err());

    // Empty verify_cmd rejected.
    let mut no_verify = valid.clone();
    no_verify.tasks[0].verify_cmd = "   ".to_owned();
    assert!(WorkDagPlanner::validate_manifest(&no_verify).is_err());

    // Claiming read-only plan/** rejected.
    let mut plan_glob = valid;
    plan_glob.tasks[0].owned_globs = vec!["plan/**".to_owned()];
    assert!(WorkDagPlanner::validate_manifest(&plan_glob).is_err());

    // Preset resolve and switching across local-airgap, balanced, deep-audit.
    let mut presets = BTreeMap::new();
    for (name, primary) in [
        ("local-airgap", "local/qwen3-coder"),
        ("balanced", "claude-sonnet"),
        ("deep-audit", "claude-opus"),
    ] {
        presets.insert(
            name.to_owned(),
            ModelPresetProfile {
                primary: primary.to_owned(),
                rotation: vec![],
                max_cost_micro_usd: None,
            },
        );
    }
    let mut cfg = UserGlobalSwarmConfig {
        active_preset: Some("local-airgap".to_owned()),
        aliases: BTreeMap::new(),
        presets,
        roles: SwarmRoleToggles::default(),
        org_locked_aliases: false,
    };
    assert_eq!(
        resolve_active_preset(&cfg, None)
            .ok()
            .flatten()
            .map(|(n, p)| (n, p.primary.as_str())),
        Some(("local-airgap", "local/qwen3-coder"))
    );
    assert_eq!(
        resolve_active_preset(&cfg, Some("balanced"))
            .ok()
            .flatten()
            .map(|(n, _)| n),
        Some("balanced")
    );
    assert_eq!(
        switch_active_preset(&mut cfg, "deep-audit").map(|p| p.primary.as_str()),
        Ok("claude-opus")
    );
    assert_eq!(cfg.active_preset.as_deref(), Some("deep-audit"));
    assert!(matches!(
        switch_active_preset(&mut cfg, "missing-preset"),
        Err(KernelError::ConfigWeakenDenied(_))
    ));
}

#[test]
fn apply_key_dep_edit_adds_dedups_removes_checks_digest_and_preserves_body() {
    let raw = b"<!-- srx:plan:meta -->\r\n```toml\r\nschema_version = 1\r\nid = \"01a293eb-aab7-74c2-b52d-bb1fa1741002\"\r\nkey = \"t-beta\"\r\nkind = \"task\"\r\ntitle = \"Beta\"\r\nstatus = \"todo\"\r\npriority = \"p1\"\r\ndepends_on = [\"t-alpha\"]\r\nlabels = []\r\n```\r\n\r\n# Body preserved\r\nLine two.\r\n";
    let digest = ContentDigest::compute(raw);

    // Stale digest rejected.
    let stale = ContentDigest([0xAAu8; 32]);
    assert!(apply_key_dep_edit(raw, Some(stale), "t-gamma", true).is_err());

    // Invalid blocker key rejected.
    assert!(apply_key_dep_edit(raw, Some(digest), "BAD KEY", true).is_err());

    // Add new blocker key and preserve CRLF + body.
    let added = apply_key_dep_edit(raw, Some(digest), "t-gamma", true)
        .unwrap_or_else(|e| panic!("add dep failed: {e}"));
    let added_str = std::str::from_utf8(&added).unwrap_or("");
    assert!(added_str.contains("\"t-alpha\""));
    assert!(added_str.contains("\"t-gamma\""));
    assert!(added_str.ends_with("\r\n\r\n# Body preserved\r\nLine two.\r\n"));

    // Duplicate add is idempotent.
    let deduped = apply_key_dep_edit(&added, None, "t-gamma", true)
        .unwrap_or_else(|e| panic!("dedup add failed: {e}"));
    let deduped_str = std::str::from_utf8(&deduped).unwrap_or("");
    assert_eq!(deduped_str.matches("\"t-gamma\"").count(), 1);

    // Remove blocker key and preserve body.
    let removed = apply_key_dep_edit(&deduped, None, "t-alpha", false)
        .unwrap_or_else(|e| panic!("remove dep failed: {e}"));
    let removed_str = std::str::from_utf8(&removed).unwrap_or("");
    assert!(!removed_str.contains("\"t-alpha\""));
    assert!(removed_str.contains("\"t-gamma\""));
    assert!(removed_str.ends_with("\r\n\r\n# Body preserved\r\nLine two.\r\n"));
}

#[test]
fn swarm_or_config_defaults_off_and_validates_bounds() {
    let cfg = SwarmOrConfig::default();
    assert!(!cfg.enabled);
    assert_eq!(cfg.mmas_max_entries, MMAS_MAX_ENTRIES);
    assert_eq!(cfg.mmas_evaporation_bps, MMAS_DEFAULT_EVAPORATION_BPS);
    assert_eq!(cfg.abc_cold_audit_reserve_pct, ABC_COLD_AUDIT_RESERVE_PCT);
    assert!(cfg.validate().is_ok());

    let mut bad_reserve = cfg.clone();
    bad_reserve.abc_cold_audit_reserve_pct = 29;
    assert!(matches!(
        bad_reserve.validate(),
        Err(KernelError::PolicyDenied(_))
    ));

    let mut bad_evap = cfg;
    bad_evap.mmas_evaporation_bps = 10_000;
    assert!(matches!(
        bad_evap.validate(),
        Err(KernelError::PlanInvalid(_))
    ));
}

#[test]
fn mmas_stigmergy_bounds_evaporates_evicts_and_ranks_deterministically() {
    let mut mmas = MmasStigmergy::new(3, MMAS_DEFAULT_EVAPORATION_BPS)
        .unwrap_or_else(|e| panic!("mmas new: {e}"));
    mmas.reinforce("crates/a", 450); // 50 + 450 = 500
    mmas.reinforce("crates/b", 2_000); // clamped to 1_000
    mmas.reinforce("crates/c", 150); // 50 + 150 = 200
    assert_eq!(mmas.len(), 3);
    assert_eq!(mmas.pheromone_milli("crates/b"), MMAS_MAX_MILLI);
    assert_eq!(mmas.pheromone_milli("missing"), MMAS_MIN_MILLI);

    // Adding a 4th key evicts weakest ("crates/c", 200).
    mmas.reinforce("crates/d", 300); // 350
    assert_eq!(mmas.len(), 3);
    assert_eq!(mmas.pheromone_milli("crates/c"), MMAS_MIN_MILLI);

    // Evaporation rho=0.2 multiplies by 0.8.
    mmas.evaporate_all();
    assert_eq!(mmas.pheromone_milli("crates/b"), 800);
    assert_eq!(mmas.pheromone_milli("crates/a"), 400);
    assert_eq!(mmas.pheromone_milli("crates/d"), 280);

    // Penalize clamps at MMAS_MIN_MILLI.
    mmas.penalize("crates/d", 999);
    assert_eq!(mmas.pheromone_milli("crates/d"), MMAS_MIN_MILLI);
    assert_eq!(
        mmas.ranked_keys(),
        vec![
            ("crates/b".to_owned(), 800),
            ("crates/a".to_owned(), 400),
            ("crates/d".to_owned(), 50),
        ]
    );
}

#[test]
fn rcpsp_scheduler_enforces_priority_capacity_globs_and_rejects_cycles() {
    let tasks = vec![
        RcpspTask {
            key: "t-high".to_owned(),
            priority: srx_proto::PlanPriority::P0,
            duration_ticks: 2,
            resource_units: 2,
            depends_on: vec![],
            owned_globs: vec!["crates/a/**".to_owned()],
        },
        RcpspTask {
            key: "t-overlap".to_owned(),
            priority: srx_proto::PlanPriority::P1,
            duration_ticks: 1,
            resource_units: 1,
            depends_on: vec![],
            owned_globs: vec!["crates/a/src/lib.rs".to_owned()],
        },
        RcpspTask {
            key: "t-parallel".to_owned(),
            priority: srx_proto::PlanPriority::P2,
            duration_ticks: 1,
            resource_units: 1,
            depends_on: vec![],
            owned_globs: vec!["crates/b/**".to_owned()],
        },
        RcpspTask {
            key: "t-after".to_owned(),
            priority: srx_proto::PlanPriority::P0,
            duration_ticks: 1,
            resource_units: 1,
            depends_on: vec!["t-high".to_owned(), "t-overlap".to_owned()],
            owned_globs: vec!["crates/a/**".to_owned()],
        },
    ];
    let sched = RcpspScheduler::schedule(&tasks, 3, 2).unwrap_or_else(|e| panic!("schedule: {e}"));
    let slot = |k: &str| {
        sched
            .tasks
            .iter()
            .find(|t| t.key == k)
            .unwrap_or_else(|| panic!("missing slot {k}"))
    };
    assert_eq!(slot("t-high").start_tick, 0);
    assert_eq!(slot("t-parallel").start_tick, 0);
    // Overlapping glob task waits until tick 2 when t-high finishes.
    assert_eq!(slot("t-overlap").start_tick, 2);
    assert_eq!(slot("t-after").start_tick, 3);
    assert_eq!(sched.makespan_ticks, 4);
    assert_eq!(sched.waves.len(), 3);

    let cyclic = vec![
        RcpspTask {
            key: "a".to_owned(),
            priority: srx_proto::PlanPriority::P1,
            duration_ticks: 1,
            resource_units: 1,
            depends_on: vec!["b".to_owned()],
            owned_globs: vec![],
        },
        RcpspTask {
            key: "b".to_owned(),
            priority: srx_proto::PlanPriority::P1,
            duration_ticks: 1,
            resource_units: 1,
            depends_on: vec!["a".to_owned()],
            owned_globs: vec![],
        },
    ];
    assert!(matches!(
        RcpspScheduler::schedule(&cyclic, 2, 2),
        Err(KernelError::PlanInvalid(_))
    ));

    let plan_glob = vec![RcpspTask {
        key: "p".to_owned(),
        priority: srx_proto::PlanPriority::P1,
        duration_ticks: 1,
        resource_units: 1,
        depends_on: vec![],
        owned_globs: vec!["/plan/tasks/t-1.md".to_owned()],
    }];
    assert!(matches!(
        RcpspScheduler::schedule(&plan_glob, 2, 2),
        Err(KernelError::PolicyDenied(_))
    ));
}

#[test]
fn quorum_sensor_enforces_verified_weight_ties_and_unique_voters() {
    let p_a = [0xAA; 32];
    let p_b = [0xBB; 32];
    let signals = vec![
        QuorumSignal {
            voter_hash: [1; 32],
            proposal_digest: p_a,
            weight_bps: 4_000,
            verified_evidence: true,
        },
        QuorumSignal {
            voter_hash: [2; 32],
            proposal_digest: p_a,
            weight_bps: 3_000,
            verified_evidence: true,
        },
        QuorumSignal {
            voter_hash: [3; 32],
            proposal_digest: p_b,
            weight_bps: 3_000,
            verified_evidence: true,
        },
    ];
    assert_eq!(
        QuorumSensor::evaluate(&signals, 6_700, 2, true),
        Ok(QuorumVerdict::Reached {
            winning_digest: p_a,
            support_bps: 7_000,
            voter_count: 3,
        })
    );

    // Exact tie stays Pending.
    let tie = vec![signals[1].clone(), signals[2].clone()];
    assert!(matches!(
        QuorumSensor::evaluate(&tie, 5_000, 2, true),
        Ok(QuorumVerdict::Pending { .. })
    ));

    // Unverified signals excluded when require_verified=true.
    let unverified = vec![
        QuorumSignal {
            verified_evidence: false,
            ..signals[0].clone()
        },
        signals[2].clone(),
    ];
    assert!(matches!(
        QuorumSensor::evaluate(&unverified, 6_700, 2, true),
        Ok(QuorumVerdict::Pending { voter_count: 1, .. })
    ));

    // Duplicate voter rejected.
    let dup = vec![signals[0].clone(), signals[0].clone()];
    assert!(matches!(
        QuorumSensor::evaluate(&dup, 6_700, 2, true),
        Err(KernelError::PlanInvalid(_))
    ));
}

#[test]
fn tabu_memory_forbids_repeats_and_honors_aspiration_and_eviction() {
    let mut tabu = TabuMemory::new(2).unwrap_or_else(|e| panic!("tabu new: {e}"));
    let s1 = TabuStateKey {
        worktree_tree_oid: "tree1".to_owned(),
        diff_hunk_fingerprint: [1; 32],
    };
    let s2 = TabuStateKey {
        worktree_tree_oid: "tree2".to_owned(),
        diff_hunk_fingerprint: [2; 32],
    };
    let s3 = TabuStateKey {
        worktree_tree_oid: "tree3".to_owned(),
        diff_hunk_fingerprint: [3; 32],
    };

    assert_eq!(tabu.evaluate_candidate(&s1, None), TabuDecision::Allowed);
    tabu.record_attempt(s1.clone(), Some(500));
    assert!(matches!(
        tabu.evaluate_candidate(&s1, Some(500)),
        TabuDecision::Forbidden {
            remaining_tenure: 1
        }
    ));
    assert_eq!(
        tabu.evaluate_candidate(&s1, Some(750)),
        TabuDecision::AspirationOverride {
            previous_best_bps: Some(500),
            candidate_bps: 750,
        }
    );

    tabu.record_attempt(s2, None);
    tabu.record_attempt(s3, None);
    // Tenure cap of 2 evicted s1.
    assert_eq!(tabu.evaluate_candidate(&s1, None), TabuDecision::Allowed);
}

#[test]
fn ucb1_router_filters_airgap_and_converges_on_higher_reward() {
    let mut router = Ucb1Router::new(1_414).unwrap_or_else(|e| panic!("ucb1 new: {e}"));
    router
        .register_arm("cloud-big", false)
        .unwrap_or_else(|e| panic!("reg cloud: {e}"));
    router
        .register_arm("local-a", true)
        .unwrap_or_else(|e| panic!("reg local-a: {e}"));
    router
        .register_arm("local-b", true)
        .unwrap_or_else(|e| panic!("reg local-b: {e}"));

    // AirgapLocal never selects cloud-big.
    assert_eq!(
        router.select_arm(EgressTier::AirgapLocal, None),
        Ok("local-a".to_owned())
    );
    for _ in 0..12 {
        router
            .record_reward("local-a", 900)
            .unwrap_or_else(|e| panic!("rew a: {e}"));
        router
            .record_reward("local-b", 100)
            .unwrap_or_else(|e| panic!("rew b: {e}"));
    }
    assert_eq!(
        router.select_arm(EgressTier::AirgapLocal, None),
        Ok("local-a".to_owned())
    );
    assert!(matches!(
        router.record_reward("local-a", 1_001),
        Err(KernelError::PlanInvalid(_))
    ));
    let only_cloud = vec!["cloud-big".to_owned()];
    assert!(matches!(
        router.select_arm(EgressTier::AirgapLocal, Some(&only_cloud)),
        Err(KernelError::PolicyDenied(_))
    ));
}

#[test]
fn abc_budget_allocator_reserves_cold_audit_and_conserves_exact_micro_usd() {
    let sources = vec![
        AbcFoodSource {
            key: "branch-a".to_owned(),
            fitness_milli: 750,
            trials_without_gain: 0,
            min_micro_usd: 100,
        },
        AbcFoodSource {
            key: "branch-b".to_owned(),
            fitness_milli: 250,
            trials_without_gain: 1,
            min_micro_usd: 100,
        },
        AbcFoodSource {
            key: "branch-stale".to_owned(),
            fitness_milli: 900,
            trials_without_gain: 3,
            min_micro_usd: 50,
        },
    ];
    let total = 1_000u64;
    let plan = AbcBudgetAllocator::allocate(&sources, total, 30, 3)
        .unwrap_or_else(|e| panic!("abc alloc: {e}"));
    assert_eq!(plan.cold_audit_reserve_micro_usd, 300);
    assert_eq!(plan.abandoned_keys, vec!["branch-stale".to_owned()]);
    assert!(plan.active_allocations["branch-a"] > plan.active_allocations["branch-b"]);
    let active_sum: u64 = plan.active_allocations.values().sum();
    assert_eq!(
        plan.cold_audit_reserve_micro_usd + active_sum + plan.unallocated_micro_usd,
        total
    );

    // Reserve below 30% fails closed.
    assert!(matches!(
        AbcBudgetAllocator::allocate(&sources, total, 20, 3),
        Err(KernelError::PolicyDenied(_))
    ));
    // Over-committed minimums fail closed.
    assert!(matches!(
        AbcBudgetAllocator::allocate(&sources, 250, 30, 3),
        Err(KernelError::PolicyDenied(_))
    ));
}

#[test]
fn swarm_alias_and_llm_config_hardening() {
    let mut cfg = UserGlobalSwarmConfig::default();
    cfg.aliases
        .insert("badnl".to_owned(), "/status\nevil".to_owned());
    assert!(validate_user_global_swarm_config(&cfg).is_err());

    cfg.aliases.clear();
    cfg.aliases
        .insert("badbidi".to_owned(), "/status \u{202E}ok".to_owned());
    assert!(validate_user_global_swarm_config(&cfg).is_err());

    cfg.aliases.clear();
    cfg.aliases
        .insert("badcase".to_owned(), "/work --NO-VERIFY".to_owned());
    assert!(validate_user_global_swarm_config(&cfg).is_err());

    cfg.aliases.clear();
    for i in 0..129 {
        cfg.aliases.insert(format!("a{i}"), "/status".to_owned());
    }
    assert!(validate_user_global_swarm_config(&cfg).is_err());

    let resolver = DefaultConfigResolver;
    let zero_quota = toml_to_jcs("[llm]\nweight_cache_quota_gib = 0\n")
        .unwrap_or_else(|e| panic!("zero_quota jcs: {e}"));
    assert!(
        resolver
            .resolve_llm(None, None, None, Some(&zero_quota), false)
            .is_err()
    );

    for bad_path in [
        "relative/llama-server",
        "/opt/../bin/llama-server",
        r"/opt/llama\nserver",
    ] {
        let jcs = toml_to_jcs(&format!("[llm]\nllama_server_path = \"{bad_path}\"\n"))
            .unwrap_or_else(|e| panic!("bad_path jcs: {e}"));
        assert!(
            resolver
                .resolve_llm(None, None, None, Some(&jcs), false)
                .is_err(),
            "expected reject llama_server_path: {bad_path}"
        );
    }
}

#[test]
fn glob_overlap_detects_multistar_question_and_class_patterns() {
    use srx_proto::{WorkDispatchManifest, WorkTaskSpec};

    let manifest = |ga: &str, gb: &str| WorkDispatchManifest {
        epic_key: "e-glob".to_owned(),
        tasks: vec![
            WorkTaskSpec {
                key: "t-a".to_owned(),
                depends_on: vec![],
                owned_globs: vec![ga.to_owned()],
                verify_cmd: "cargo test -p srx-kernel".to_owned(),
            },
            WorkTaskSpec {
                key: "t-b".to_owned(),
                depends_on: vec![],
                owned_globs: vec![gb.to_owned()],
                verify_cmd: "cargo test -p srx-kernel".to_owned(),
            },
        ],
        max_concurrency: 2,
        budget_micro_usd: 1_000_000,
    };

    // Each pair matches at least one common path. V-SWM-05 must reject each pair in both orders.
    let overlapping = [
        ("src/*test*.rs", "src/mytestfile.rs"),
        ("src/lib?.rs", "src/libx.rs"),
        ("src/x?", "src/xa"),
        ("src/*.[ch]", "src/main.c"),
        ("src/a?*.rs", "src/ab.rs"),
        ("docs/*-?.md", "docs/t-1.md"),
        ("src/a*b*c", "src/a*c"),
        (
            "crates/srx-kernel/src/*.rs",
            "crates/srx-kernel/src/plan.rs",
        ),
        ("crates/a/**", "crates/a/src/lib.rs"),
    ];
    for (ga, gb) in overlapping {
        assert!(
            WorkDagPlanner::validate_manifest(&manifest(ga, gb)).is_err(),
            "expected glob overlap rejection for `{ga}` vs `{gb}`"
        );
        assert!(
            WorkDagPlanner::validate_manifest(&manifest(gb, ga)).is_err(),
            "expected glob overlap rejection for `{gb}` vs `{ga}`"
        );
    }

    // Disjoint pairs still pass, so the matcher stays exact for literal, `?`, and `[set]` tokens.
    let disjoint = [
        ("src/*test*.rs", "src/main.rs"),
        ("src/lib?.rs", "src/libxy.rs"),
        ("src/*.[ch]", "src/main.rs"),
        ("src/[!a]*.rs", "src/abc.rs"),
        ("crates/a/**", "crates/b/**"),
        ("src/a/b.rs", "src/a/b/c.rs"),
    ];
    for (ga, gb) in disjoint {
        WorkDagPlanner::validate_manifest(&manifest(ga, gb))
            .unwrap_or_else(|e| panic!("expected disjoint globs `{ga}` vs `{gb}`: {e}"));
    }

    // RCPSP serializes the overlapping pair: `t-b` waits until `t-a` finishes.
    let tasks = vec![
        RcpspTask {
            key: "t-a".to_owned(),
            priority: srx_proto::PlanPriority::P0,
            duration_ticks: 2,
            resource_units: 1,
            depends_on: vec![],
            owned_globs: vec!["src/*test*.rs".to_owned()],
        },
        RcpspTask {
            key: "t-b".to_owned(),
            priority: srx_proto::PlanPriority::P1,
            duration_ticks: 1,
            resource_units: 1,
            depends_on: vec![],
            owned_globs: vec!["src/mytestfile.rs".to_owned()],
        },
    ];
    let sched = RcpspScheduler::schedule(&tasks, 2, 2).unwrap_or_else(|e| panic!("schedule: {e}"));
    let slot = |k: &str| {
        sched
            .tasks
            .iter()
            .find(|t| t.key == k)
            .unwrap_or_else(|| panic!("missing slot {k}"))
    };
    assert_eq!(slot("t-a").start_tick, 0);
    assert_eq!(slot("t-b").start_tick, slot("t-a").finish_tick);
    assert_eq!(slot("t-b").start_tick, 2);
}
