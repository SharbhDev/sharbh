#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Integration tests for `srx-design`: Design Mode overlays (`A`/`G`/`D`), `srx-webview` IPC
//! (in-process and Unix domain socket), confined Source Map v3 lookup, `srx-editor` navigation,
//! and fail-closed DOM secret scrubbing (`FF-098`).

use srx_design::{
    BoxRect, BoxSpacing, DesignError, DesignModeSession, GeneratedSourceHint,
    InProcessWebviewTransport, OverlayMode, RawDomInspection, SourceMapV3, WorkspaceSourceResolver,
};
use srx_editor::CharOffset;
use srx_proto::{EgressTier, TrustRank};
use srx_webview::{
    BrowserProfileId, ElementRef, FrameElementSpec, IsolatedWebviewEngine, WebviewPolicy,
};
use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "srx-design-it-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn setup_engine_and_profile(
    elements: &[FrameElementSpec],
) -> Result<(IsolatedWebviewEngine, BrowserProfileId, u64), Box<dyn std::error::Error>> {
    let engine = IsolatedWebviewEngine::new(None, EgressTier::InternetRelay, false);
    let profile = BrowserProfileId::parse("design_it")?;
    engine.open_profile_sync(WebviewPolicy {
        profile: profile.clone(),
        user_agent_override: None,
        allow_downloads: false,
        preview_proxy_only: false,
    })?;
    let epoch = engine.navigate(
        &profile,
        "https://app.example/checkout",
        &[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        elements,
        1_000_000_000,
    )?;
    Ok((engine, profile, epoch))
}

#[test]
fn end_to_end_selection_overlays_sourcemap_and_editor_navigation()
-> Result<(), Box<dyn std::error::Error>> {
    let ws = temp_dir("e2e")?;
    let src_dir = ws.join("src/components");
    fs::create_dir_all(&src_dir)?;
    let component_text = "export function SaveButton() {\n  const label = 'Save';\n  return <button>{label}</button>;\n}\n";
    fs::write(src_dir.join("SaveButton.tsx"), component_text)?;

    // "AAECA" -> gen_col=0, src=0, orig_line=2, orig_col=1, name=0
    let map_json = serde_json::json!({
        "version": 3,
        "sources": ["src/components/SaveButton.tsx"],
        "names": ["SaveButton"],
        "mappings": "AAECA"
    });
    let map = SourceMapV3::parse_bytes(&serde_json::to_vec(&map_json)?)?;

    let (engine, profile, epoch) = setup_engine_and_profile(&[FrameElementSpec {
        role: "button".to_owned(),
        accessible_name: "Save".to_owned(),
    }])?;

    let resolver = WorkspaceSourceResolver::new(&ws)?;
    let mut session = DesignModeSession::new(resolver);
    assert_eq!(
        session.overlay.handle_shortcut_key('A'),
        Some(OverlayMode::Alignment)
    );
    assert_eq!(
        session.overlay.handle_shortcut_key('G'),
        Some(OverlayMode::Grid)
    );
    assert_eq!(
        session.overlay.handle_shortcut_key('D'),
        Some(OverlayMode::Dimensions)
    );

    let guides = session.overlay.compute_alignment_guides(
        &BoxRect {
            x: 20.0,
            y: 40.0,
            width: 80.0,
            height: 32.0,
        },
        &[BoxRect {
            x: 20.5,
            y: 100.0,
            width: 80.0,
            height: 32.0,
        }],
        1.0,
    )?;
    assert!(guides.iter().any(|g| g.label == "left"));
    assert!(
        session
            .overlay
            .compute_dimension_readout(
                &BoxRect {
                    x: 20.0,
                    y: 40.0,
                    width: 80.0,
                    height: 32.0,
                },
                &BoxSpacing {
                    top: 4.0,
                    right: 8.0,
                    bottom: 4.0,
                    left: 8.0,
                },
                &BoxSpacing {
                    top: 0.0,
                    right: 0.0,
                    bottom: 0.0,
                    left: 0.0,
                },
            )?
            .is_some()
    );

    let mut computed = BTreeMap::new();
    computed.insert("background-color".to_owned(), "#111111".to_owned());
    let mut proposed = BTreeMap::new();
    proposed.insert("background-color".to_owned(), "#2255ff".to_owned());

    let inspection = RawDomInspection {
        element_ref: ElementRef {
            handle: "@e1".to_owned(),
            frame_epoch: epoch,
            role: "button".to_owned(),
            accessible_name: "Save".to_owned(),
        },
        tag_name: "button".to_owned(),
        input_type: None,
        css_selector: "button.save".to_owned(),
        attributes: BTreeMap::new(),
        computed_styles: computed,
        proposed_styles: proposed,
        text_excerpt: Some("Save".to_owned()),
        raw_html: None,
        cookies: None,
        auth_headers: None,
        source_hint: Some(GeneratedSourceHint {
            generated_line: 0,
            generated_column: 0,
        }),
    };

    let transport = InProcessWebviewTransport(&engine);
    let outcome = session.inspect_and_navigate(&transport, &profile, &inspection, Some(&map))?;
    assert_eq!(outcome.payload.trust_rank, TrustRank::UntrustedExternal);
    assert_eq!(outcome.payload.css_token_diffs.len(), 1);
    assert_eq!(
        outcome
            .payload
            .source_location
            .as_ref()
            .map(|s| s.relative_path.as_str()),
        Some("src/components/SaveButton.tsx")
    );

    let (_buf, nav) = outcome
        .editor_navigation
        .ok_or("expected editor navigation target")?;
    assert_eq!(
        nav.relative_path,
        PathBuf::from("src/components/SaveButton.tsx")
    );
    assert_eq!(nav.line, 2);
    assert_eq!(nav.column_char, 1);
    assert_eq!(nav.line_preview, "  return <button>{label}</button>;");

    // Verify exact CharOffset calculation across lines 0 and 1 plus column 1.
    let expected_offset = "export function SaveButton() {\n  const label = 'Save';\n"
        .chars()
        .count() as u64
        + 1;
    assert_eq!(nav.cursor.anchor, CharOffset(expected_offset));
    assert_eq!(nav.cursor.head, CharOffset(expected_offset));

    let _ = fs::remove_dir_all(&ws);
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_socket_transport_inspects_live_webview_daemon() -> Result<(), Box<dyn std::error::Error>> {
    use srx_design::UnixSocketWebviewTransport;
    use srx_webview::WebviewIpcServer;
    use std::sync::Arc;

    // Keep Unix socket path short enough for macOS SUN_LEN (104 bytes).
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let ws = PathBuf::from(format!(
        "/tmp/sd-u-{}-{}",
        std::process::id(),
        nanos % 1_000_000
    ));
    fs::create_dir_all(&ws)?;
    let sock_path = ws.join("w.sock");
    let (engine, profile, epoch) = setup_engine_and_profile(&[FrameElementSpec {
        role: "link".to_owned(),
        accessible_name: "Docs".to_owned(),
    }])?;
    let engine = Arc::new(engine);
    let server = WebviewIpcServer::bind(&sock_path)?;
    let server_engine = Arc::clone(&engine);
    let handle = std::thread::spawn(move || server.serve_one(&server_engine));

    let resolver = WorkspaceSourceResolver::new(&ws)?;
    let mut session = DesignModeSession::new(resolver);
    let transport = UnixSocketWebviewTransport {
        sock_path: sock_path.clone(),
    };
    let inspection = RawDomInspection {
        element_ref: ElementRef {
            handle: "@e1".to_owned(),
            frame_epoch: epoch,
            role: "link".to_owned(),
            accessible_name: "Docs".to_owned(),
        },
        tag_name: "a".to_owned(),
        input_type: None,
        css_selector: "a.docs".to_owned(),
        attributes: BTreeMap::new(),
        computed_styles: BTreeMap::new(),
        proposed_styles: BTreeMap::new(),
        text_excerpt: None,
        raw_html: None,
        cookies: None,
        auth_headers: None,
        source_hint: None,
    };
    let outcome = session.inspect_and_navigate(&transport, &profile, &inspection, None)?;
    assert_eq!(outcome.payload.element_handle, "@e1");
    assert_eq!(outcome.payload.frame_epoch, epoch);

    let server_res = handle.join().map_err(|_| "server thread panicked")?;
    server_res?;
    let _ = fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn rejects_stale_frame_epoch_after_navigation() -> Result<(), Box<dyn std::error::Error>> {
    let ws = temp_dir("stale-epoch")?;
    let (engine, profile, epoch1) = setup_engine_and_profile(&[FrameElementSpec {
        role: "button".to_owned(),
        accessible_name: "Old".to_owned(),
    }])?;
    let epoch2 = engine.navigate(
        &profile,
        "https://app.example/next",
        &[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        &[FrameElementSpec {
            role: "button".to_owned(),
            accessible_name: "New".to_owned(),
        }],
        2_000_000_000,
    )?;
    assert!(epoch2 > epoch1);

    let resolver = WorkspaceSourceResolver::new(&ws)?;
    let mut session = DesignModeSession::new(resolver);
    let transport = InProcessWebviewTransport(&engine);
    let stale_inspection = RawDomInspection {
        element_ref: ElementRef {
            handle: "@e1".to_owned(),
            frame_epoch: epoch1,
            role: "button".to_owned(),
            accessible_name: "Old".to_owned(),
        },
        tag_name: "button".to_owned(),
        input_type: None,
        css_selector: "button.old".to_owned(),
        attributes: BTreeMap::new(),
        computed_styles: BTreeMap::new(),
        proposed_styles: BTreeMap::new(),
        text_excerpt: None,
        raw_html: None,
        cookies: None,
        auth_headers: None,
        source_hint: None,
    };

    let err = session.inspect_and_navigate(&transport, &profile, &stale_inspection, None);
    assert!(matches!(
        err,
        Err(DesignError::StaleElementEpoch { expected, got })
        if expected == epoch2 && got == epoch1
    ));

    let _ = fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn rejects_sourcemap_escapes_and_symlinks() -> Result<(), Box<dyn std::error::Error>> {
    let base = temp_dir("sm-escape")?;
    let ws = base.join("ws");
    let outside = base.join("outside");
    fs::create_dir_all(&ws)?;
    fs::create_dir_all(&outside)?;
    let outside_file = outside.join("secret.tsx");
    fs::write(&outside_file, "export const secret = 1;\n")?;

    let resolver = WorkspaceSourceResolver::new(&ws)?;
    for src in ["../outside/secret.tsx", "/etc/passwd", "file:///etc/passwd"] {
        let map_json = serde_json::json!({
            "version": 3,
            "sources": [src],
            "names": [],
            "mappings": "AAAA"
        });
        let map = SourceMapV3::parse_bytes(&serde_json::to_vec(&map_json)?)?;
        assert!(matches!(
            resolver.resolve_generated_position(&map, 0, 0),
            Err(DesignError::WorkspaceEscape(_))
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside_file, ws.join("escape.tsx"))?;
        let map_json = serde_json::json!({
            "version": 3,
            "sources": ["escape.tsx"],
            "names": [],
            "mappings": "AAAA"
        });
        let map = SourceMapV3::parse_bytes(&serde_json::to_vec(&map_json)?)?;
        assert!(matches!(
            resolver.resolve_generated_position(&map, 0, 0),
            Err(DesignError::SymlinkRejected(_))
        ));
    }

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn integration_dom_scrub_blocks_all_secrets_across_ipc_boundary()
-> Result<(), Box<dyn std::error::Error>> {
    let ws = temp_dir("scrub")?;
    fs::create_dir_all(ws.join("src"))?;
    fs::write(
        ws.join("src/Auth.tsx"),
        "export function Auth() { return null; }\n",
    )?;
    let map_json = serde_json::json!({
        "version": 3,
        "sources": ["src/Auth.tsx"],
        "names": ["Auth"],
        "mappings": "AAAAA"
    });
    let map = SourceMapV3::parse_bytes(&serde_json::to_vec(&map_json)?)?;

    let (engine, profile, epoch) = setup_engine_and_profile(&[FrameElementSpec {
        role: "textbox".to_owned(),
        accessible_name: "Password".to_owned(),
    }])?;

    let gh_tok = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
    let sk_tok = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sig9876543210abcdef";
    let pw = "TopSecretPass!42";
    let cookie = "session=rawcookie98765; HttpOnly; Secure";

    let mut attrs = BTreeMap::new();
    attrs.insert("value".to_owned(), pw.to_owned());
    attrs.insert("data-token".to_owned(), gh_tok.clone());
    let mut headers = BTreeMap::new();
    headers.insert("Authorization".to_owned(), format!("Bearer {sk_tok}"));
    let mut computed = BTreeMap::new();
    computed.insert("border-color".to_owned(), "#cccccc".to_owned());
    let mut proposed = BTreeMap::new();
    proposed.insert("border-color".to_owned(), "#0066cc".to_owned());
    proposed.insert("--leak".to_owned(), format!("Bearer {jwt}"));

    let inspection = RawDomInspection {
        element_ref: ElementRef {
            handle: "@e1".to_owned(),
            frame_epoch: epoch,
            role: "textbox".to_owned(),
            accessible_name: "Password".to_owned(),
        },
        tag_name: "input".to_owned(),
        input_type: Some("password".to_owned()),
        css_selector: format!("input[name='pw'][data-c='{cookie}']"),
        attributes: attrs,
        computed_styles: computed,
        proposed_styles: proposed,
        text_excerpt: Some(pw.to_owned()),
        raw_html: Some(format!("<input type=\"password\" value=\"{pw}\">")),
        cookies: Some(cookie.to_owned()),
        auth_headers: Some(headers),
        source_hint: Some(GeneratedSourceHint {
            generated_line: 0,
            generated_column: 0,
        }),
    };

    let resolver = WorkspaceSourceResolver::new(&ws)?;
    let mut session = DesignModeSession::new(resolver);
    let transport = InProcessWebviewTransport(&engine);
    let outcome = session.inspect_and_navigate(&transport, &profile, &inspection, Some(&map))?;
    let serialized = serde_json::to_string(&outcome.payload)?;

    for secret in [gh_tok.as_str(), sk_tok.as_str(), jwt, pw, "rawcookie98765"] {
        assert!(
            !serialized.contains(secret),
            "serialized IPC payload leaked secret: {secret}"
        );
    }
    assert_eq!(outcome.payload.trust_rank, TrustRank::UntrustedExternal);
    assert!(serialized.contains("src/Auth.tsx"));
    assert!(serialized.contains("#0066cc"));

    let _ = fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn design_hardening_strict_serde_and_bounded_open_source() -> Result<(), Box<dyn std::error::Error>>
{
    use srx_design::{
        OverlayGridConfig, SanitizedDesignPayload, SourceNavigationTarget, open_source_in_editor,
    };

    let bad_grid =
        r#"{"columns":12,"gutter_px":16.0,"margin_px":24.0,"baseline_px":8.0,"extra":1}"#;
    assert!(serde_json::from_str::<OverlayGridConfig>(bad_grid).is_err());

    let bad_rect = r#"{"x":0.0,"y":0.0,"width":10.0,"height":10.0,"extra":true}"#;
    assert!(serde_json::from_str::<BoxRect>(bad_rect).is_err());

    let bad_payload = r#"{"trust_rank":"UntrustedExternal","element_handle":"@e1","frame_epoch":1,"role":"button","tag_name":"button","css_selector":"button","css_token_diffs":[],"redaction_count":0,"raw_html":"<script>"}"#;
    assert!(serde_json::from_str::<SanitizedDesignPayload>(bad_payload).is_err());

    let ws = temp_dir("open-bounded")?;
    let file_path = ws.join("sample.rs");
    fs::write(&file_path, "fn main() {}\n")?;
    let target = SourceNavigationTarget {
        relative_path: PathBuf::from("sample.rs"),
        canonical_path: file_path.clone(),
        line: 0,
        column: 0,
        symbol_name: None,
    };

    assert!(matches!(
        open_source_in_editor(&target, 0),
        Err(DesignError::FileTooLarge { bytes: 0, limit: 0 })
    ));
    assert!(matches!(
        open_source_in_editor(&target, 4),
        Err(DesignError::FileTooLarge { limit: 4, .. })
    ));
    let (_buf, nav) = open_source_in_editor(&target, 1024)?;
    assert_eq!(nav.line_preview, "fn main() {}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link_path = ws.join("link.rs");
        symlink(&file_path, &link_path)?;
        let link_target = SourceNavigationTarget {
            relative_path: PathBuf::from("link.rs"),
            canonical_path: link_path,
            line: 0,
            column: 0,
            symbol_name: None,
        };
        assert!(matches!(
            open_source_in_editor(&link_target, 1024),
            Err(DesignError::SymlinkRejected(_))
        ));
    }

    let _ = fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn open_source_in_editor_maps_utf16_source_map_column_to_char_column()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_design::{SourceNavigationTarget, open_source_in_editor};

    // Source Map v3 (ECMA-426) columns count UTF-16 code units; U+1F525 is 2 units, 1 char.
    let line0 = "const s = '\u{1F525}'; go();";
    let line1 = "\u{1F525}\u{1F525}x";
    let ws = temp_dir("open-utf16")?;
    let file_path = ws.join("emoji.ts");
    fs::write(&file_path, format!("{line0}\n{line1}\n"))?;
    let open_at = |line: u32, column: u32| {
        let target = SourceNavigationTarget {
            relative_path: PathBuf::from("emoji.ts"),
            canonical_path: file_path.clone(),
            line,
            column,
            symbol_name: None,
        };
        open_source_in_editor(&target, 1024)
    };

    // `go` starts at UTF-16 column 16 and char column 15 on line 0.
    let go_char = "const s = '\u{1F525}'; ".chars().count() as u64;
    let go_utf16 = "const s = '\u{1F525}'; ".encode_utf16().count() as u32;
    let (_buf, nav) = open_at(0, go_utf16)?;
    assert_eq!(nav.column_char, go_char);
    assert_eq!(nav.cursor.head, CharOffset(go_char));

    // A column inside the surrogate pair rounds down to the emoji char.
    let emoji_char = "const s = '".chars().count() as u64;
    let (_buf, nav) = open_at(0, emoji_char as u32 + 1)?;
    assert_eq!(nav.column_char, emoji_char);
    assert_eq!(nav.cursor.head, CharOffset(emoji_char));

    // Line 1: `x` is at UTF-16 column 4 and char column 2; past the end clamps to 3 chars.
    let line1_start = line0.chars().count() as u64 + 1;
    let (_buf, nav) = open_at(1, 4)?;
    assert_eq!(nav.column_char, 2);
    assert_eq!(nav.cursor.head, CharOffset(line1_start + 2));
    let (_buf, nav) = open_at(1, 99)?;
    assert_eq!(nav.column_char, 3);
    assert_eq!(nav.cursor.head, CharOffset(line1_start + 3));

    let _ = fs::remove_dir_all(&ws);
    Ok(())
}
