#![cfg(feature = "gpui-headless")]
#![forbid(unsafe_code)]

//! Red-First headless GPUI `VisualTestContext` integration tests (`design/testing.md`).

use gpui::{
    Bounds, EntityInputHandler, Modifiers, Pixels, Point, TestAppContext, VisualTestContext, point,
    px, size,
};
use proptest::prelude::*;
use srx_icons::community::{CommunityThemeId, ThemeRef};
use srx_icons::theme::ThemeId;
use srx_kit::WorkspaceMode;
use srx_kit::density::UiDensity;
use srx_ui::gpui::input::{
    TextInputImeState, byte_to_utf16_offset, utf16_len, utf16_to_byte_offset,
};
use srx_ui::gpui_app::{InputTarget, InspectorTab, MainStageOverlay, SharbhDesktopView};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Verifies layout geometry for `CiTier 1` (`ADR-0026`, `ADR-0028`).
#[derive(Debug, Clone, Copy)]
struct LayoutAudit {
    eps: Pixels,
}

impl LayoutAudit {
    /// Creates an audit helper with the specified pixel tolerance.
    const fn new(eps: Pixels) -> Self {
        Self { eps }
    }

    fn check_eps(&self) -> Result<f32, String> {
        let e = f32::from(self.eps);
        if e.is_finite() && e >= 0.0 {
            Ok(e)
        } else {
            Err(format!("LayoutAudit eps must be finite and >= 0: {e:?}"))
        }
    }

    fn check_finite_non_negative(bounds: Bounds<Pixels>, label: &str) -> Result<(), String> {
        let x = f32::from(bounds.origin.x);
        let y = f32::from(bounds.origin.y);
        let w = f32::from(bounds.size.width);
        let h = f32::from(bounds.size.height);
        if x.is_finite() && y.is_finite() && w.is_finite() && h.is_finite() && w >= 0.0 && h >= 0.0
        {
            Ok(())
        } else {
            Err(format!(
                "{label} has non-finite or negative bounds: {bounds:?}"
            ))
        }
    }

    /// Reads `selector` bounds from `vcx` and asserts a positive area.
    #[track_caller]
    fn require_bounds(
        &self,
        vcx: &mut VisualTestContext,
        selector: &'static str,
    ) -> Bounds<Pixels> {
        let bounds = must_some(vcx.debug_bounds(selector), selector);
        self.assert_non_zero(bounds, selector);
        bounds
    }

    /// Verifies that `bounds` has finite coordinates and positive width and height.
    fn check_non_zero(&self, bounds: Bounds<Pixels>, label: &str) -> Result<(), String> {
        let _ = self.check_eps()?;
        Self::check_finite_non_negative(bounds, label)?;
        if bounds.size.width > px(0.0) && bounds.size.height > px(0.0) {
            Ok(())
        } else {
            Err(format!("{label} has non-positive size: {bounds:?}"))
        }
    }

    /// Asserts that `bounds` has finite coordinates and positive width and height.
    #[track_caller]
    fn assert_non_zero(&self, bounds: Bounds<Pixels>, label: &str) {
        if let Err(msg) = self.check_non_zero(bounds, label) {
            panic!("{msg}");
        }
    }

    /// Verifies that `inner` fits inside `outer` within `self.eps`.
    fn check_contained(
        &self,
        inner: Bounds<Pixels>,
        outer: Bounds<Pixels>,
        label: &str,
    ) -> Result<(), String> {
        let eps = self.check_eps()?;
        Self::check_finite_non_negative(inner, &format!("{label} inner"))?;
        Self::check_finite_non_negative(outer, &format!("{label} outer"))?;
        let ix = f32::from(inner.origin.x);
        let iy = f32::from(inner.origin.y);
        let ir = ix + f32::from(inner.size.width);
        let ib = iy + f32::from(inner.size.height);
        let ox = f32::from(outer.origin.x);
        let oy = f32::from(outer.origin.y);
        let or = ox + f32::from(outer.size.width);
        let ob = oy + f32::from(outer.size.height);
        if ix + eps >= ox && iy + eps >= oy && ir <= or + eps && ib <= ob + eps {
            Ok(())
        } else {
            Err(format!(
                "{label} overflows outer bounds (eps={:?}): inner={inner:?} outer={outer:?}",
                self.eps
            ))
        }
    }

    /// Asserts that `inner` fits inside `outer` within `self.eps`.
    #[track_caller]
    fn assert_contained(&self, inner: Bounds<Pixels>, outer: Bounds<Pixels>, label: &str) {
        if let Err(msg) = self.check_contained(inner, outer, label) {
            panic!("{msg}");
        }
    }

    /// Verifies that sibling rectangles `a` and `b` do not overlap past `self.eps`.
    fn check_disjoint(
        &self,
        a: Bounds<Pixels>,
        b: Bounds<Pixels>,
        label: &str,
    ) -> Result<(), String> {
        let eps = self.check_eps()?;
        Self::check_finite_non_negative(a, &format!("{label} a"))?;
        Self::check_finite_non_negative(b, &format!("{label} b"))?;
        let ax = f32::from(a.origin.x);
        let ay = f32::from(a.origin.y);
        let ar = ax + f32::from(a.size.width);
        let ab = ay + f32::from(a.size.height);
        let bx = f32::from(b.origin.x);
        let by = f32::from(b.origin.y);
        let br = bx + f32::from(b.size.width);
        let bb = by + f32::from(b.size.height);
        let overlap_x = ar.min(br) - ax.max(bx);
        let overlap_y = ab.min(bb) - ay.max(by);
        if overlap_x <= eps || overlap_y <= eps {
            Ok(())
        } else {
            Err(format!(
                "{label} overlap exceeds eps={:?}: a={a:?} b={b:?} overlap=({overlap_x:?}, {overlap_y:?})",
                self.eps
            ))
        }
    }

    /// Asserts that sibling rectangles `a` and `b` do not overlap past `self.eps`.
    #[track_caller]
    fn assert_disjoint(&self, a: Bounds<Pixels>, b: Bounds<Pixels>, label: &str) {
        if let Err(msg) = self.check_disjoint(a, b, label) {
            panic!("{msg}");
        }
    }

    /// Verifies that every pair in `items` is disjoint within `self.eps`.
    fn check_all_disjoint(
        &self,
        items: &[(&str, Bounds<Pixels>)],
        context: &str,
    ) -> Result<(), String> {
        let _ = self.check_eps()?;
        for &(id, b) in items {
            Self::check_finite_non_negative(b, &format!("{context}: {id}"))?;
        }
        for i in 0..items.len() {
            for j in (i + 1)..items.len() {
                let (id_a, ba) = items[i];
                let (id_b, bb) = items[j];
                self.check_disjoint(ba, bb, &format!("{context}: {id_a} vs {id_b}"))?;
            }
        }
        Ok(())
    }

    /// Asserts that every pair in `items` is disjoint within `self.eps`.
    #[track_caller]
    fn assert_all_disjoint(&self, items: &[(&str, Bounds<Pixels>)], context: &str) {
        if let Err(msg) = self.check_all_disjoint(items, context) {
            panic!("{msg}");
        }
    }

    /// Verifies that `bounds` meets at least `min_width` minus `self.eps`.
    fn check_min_width(
        &self,
        bounds: Bounds<Pixels>,
        min_width: Pixels,
        label: &str,
    ) -> Result<(), String> {
        let eps = self.check_eps()?;
        Self::check_finite_non_negative(bounds, label)?;
        let min_w = f32::from(min_width);
        if !min_w.is_finite() || min_w < 0.0 {
            return Err(format!("{label} minimum width is invalid: {min_width:?}"));
        }
        if f32::from(bounds.size.width) + eps >= min_w {
            Ok(())
        } else {
            Err(format!(
                "{label} width {:?} falls below minimum {min_width:?} (eps={:?})",
                bounds.size.width, self.eps
            ))
        }
    }

    /// Asserts that `bounds` meets at least `min_width` minus `self.eps`.
    #[track_caller]
    fn assert_min_width(&self, bounds: Bounds<Pixels>, min_width: Pixels, label: &str) {
        if let Err(msg) = self.check_min_width(bounds, min_width, label) {
            panic!("{msg}");
        }
    }

    /// Verifies that `before` and `after` match within `self.eps`.
    fn check_stable(
        &self,
        before: Bounds<Pixels>,
        after: Bounds<Pixels>,
        label: &str,
    ) -> Result<(), String> {
        let eps = self.check_eps()?;
        Self::check_finite_non_negative(before, &format!("{label} before"))?;
        Self::check_finite_non_negative(after, &format!("{label} after"))?;
        let dx = (f32::from(before.origin.x) - f32::from(after.origin.x)).abs();
        let dy = (f32::from(before.origin.y) - f32::from(after.origin.y)).abs();
        let dw = (f32::from(before.size.width) - f32::from(after.size.width)).abs();
        let dh = (f32::from(before.size.height) - f32::from(after.size.height)).abs();
        if dx <= eps && dy <= eps && dw <= eps && dh <= eps {
            Ok(())
        } else {
            Err(format!(
                "{label} shifted past eps={:?}: before={before:?} after={after:?}",
                self.eps
            ))
        }
    }

    /// Asserts that `before` and `after` match within `self.eps`.
    #[track_caller]
    fn assert_stable(&self, before: Bounds<Pixels>, after: Bounds<Pixels>, label: &str) {
        if let Err(msg) = self.check_stable(before, after, label) {
            panic!("{msg}");
        }
    }

    /// Verifies that an IME caret rectangle has positive area and stays inside `field`.
    fn check_ime_anchor_aligned(
        &self,
        caret: Bounds<Pixels>,
        field: Bounds<Pixels>,
        label: &str,
    ) -> Result<(), String> {
        self.check_non_zero(caret, &format!("{label} caret"))?;
        self.check_non_zero(field, &format!("{label} field"))?;
        self.check_contained(caret, field, &format!("{label} caret in field"))
    }

    /// Asserts that an IME caret rectangle has positive area and stays inside `field`.
    #[track_caller]
    fn assert_ime_anchor_aligned(&self, caret: Bounds<Pixels>, field: Bounds<Pixels>, label: &str) {
        if let Err(msg) = self.check_ime_anchor_aligned(caret, field, label) {
            panic!("{msg}");
        }
    }
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn make_temp_workspace(tag: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-gpui-headless-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        std::fs::create_dir_all(&dir).is_ok(),
        "create temp workspace"
    );
    assert!(
        std::fs::write(dir.join("a.rs"), "fn alpha() {}\n").is_ok(),
        "write a.rs"
    );
    assert!(
        std::fs::write(dir.join("b.rs"), "fn beta() {}\n").is_ok(),
        "write b.rs"
    );
    dir
}

fn bounds_center(bounds: Bounds<Pixels>) -> Point<Pixels> {
    point(
        bounds.origin.x + bounds.size.width * 0.5,
        bounds.origin.y + bounds.size.height * 0.5,
    )
}

fn must_some<T>(value: Option<T>, label: &str) -> T {
    match value {
        Some(v) => v,
        None => panic!("expected Some for {label}"),
    }
}

fn open_test_view(
    cx: &mut TestAppContext,
    workspace: Option<PathBuf>,
) -> (gpui::Entity<SharbhDesktopView>, &mut VisualTestContext) {
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view =
            SharbhDesktopView::with_workspace(None, workspace, false, ThemeId::SharbhDark, false);
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();
    (view, vcx)
}

#[test]
fn palette_card_click_does_not_close_palette() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    view.update(vcx, |v, cx| {
        v.open_palette();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let card_bounds = must_some(
        vcx.debug_bounds("palette-card"),
        "palette-card bounds recorded",
    );
    // Click inside the search header (non-actionable chrome) rather than an action row in `list`.
    let header_pt = point(
        card_bounds.origin.x + px(40.0),
        card_bounds.origin.y + px(20.0),
    );
    vcx.simulate_click(header_pt, Modifiers::none());
    vcx.run_until_parked();

    let still_open = view.read_with(vcx, |v, _| v.palette_open);
    assert!(
        still_open,
        "clicking inside palette-card must not bubble to palette-scrim and close the modal"
    );

    vcx.simulate_click(point(px(20.0), px(20.0)), Modifiers::none());
    vcx.run_until_parked();
    let closed = view.read_with(vcx, |v, _| !v.palette_open);
    assert!(
        closed,
        "clicking palette-scrim outside card must close palette"
    );
}

#[test]
fn settings_card_click_does_not_close_settings() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    view.update(vcx, |v, cx| {
        v.open_settings();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let card_bounds = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card bounds recorded",
    );
    vcx.simulate_click(bounds_center(card_bounds), Modifiers::none());
    vcx.run_until_parked();

    let still_open = view.read_with(vcx, |v, _| v.settings_open);
    assert!(
        still_open,
        "clicking inside settings-card must not bubble to settings-scrim and close the modal"
    );

    vcx.simulate_click(point(px(20.0), px(20.0)), Modifiers::none());
    vcx.run_until_parked();
    let closed = view.read_with(vcx, |v, _| !v.settings_open);
    assert!(
        closed,
        "clicking settings-scrim outside card must close settings"
    );
}

#[test]
fn code_tab_close_click_does_not_reopen_tab() {
    let ws = make_temp_workspace("tab-close");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));

    view.update(vcx, |v, cx| {
        assert!(v.open_workspace_file("a.rs").is_ok(), "open a.rs");
        assert!(v.open_workspace_file("b.rs").is_ok(), "open b.rs");
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let audit = LayoutAudit::new(px(1.0));
    let stage_bounds = audit.require_bounds(vcx, "workbench-center-stage");
    let close_bounds = audit.require_bounds(vcx, "code-tab-close-a.rs");
    audit.assert_contained(close_bounds, stage_bounds, "code-tab-close-a.rs in stage");
    vcx.simulate_click(bounds_center(close_bounds), Modifiers::none());
    vcx.run_until_parked();

    let (still_listed, active_rel) = view.read_with(vcx, |v, _| {
        (
            v.open_tabs.iter().any(|t| t == "a.rs"),
            v.workspace.active_doc.as_ref().map(|d| d.rel_path.clone()),
        )
    });
    let _ = std::fs::remove_dir_all(&ws);
    assert!(
        !still_listed,
        "clicking code-tab-close-a.rs must not bubble to code-tab-a.rs and reopen a.rs"
    );
    assert_ne!(
        active_rel.as_deref(),
        Some("a.rs"),
        "active document must not be a.rs after closing its tab"
    );
}

#[test]
fn ime_input_reaches_window_and_all_input_targets() {
    let ws = make_temp_workspace("ime");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));

    let string_targets = [
        InputTarget::QuickOpen,
        InputTarget::WorkspaceSearch,
        InputTarget::EditorFind,
        InputTarget::EditorLine,
        InputTarget::SessionCommand,
        InputTarget::ChatComposer,
        InputTarget::InlineCommand,
        InputTarget::BrowserUrl,
        InputTarget::SettingsSearch,
        InputTarget::SchedulePrompt,
        InputTarget::ScheduleCron,
    ];

    for target in string_targets {
        view.update(vcx, |v, cx| {
            v.palette_open = false;
            v.settings_open = false;
            v.approval_capsule_open = false;
            assert!(v.focus_input(target).is_ok(), "focus {target:?}");
            match target {
                InputTarget::QuickOpen => v.workspace.quick_open_query.clear(),
                InputTarget::WorkspaceSearch => v.workspace.workspace_search_query.clear(),
                InputTarget::EditorFind => v.editor_find_buf.clear(),
                InputTarget::EditorLine => v.editor_line_buf.clear(),
                InputTarget::SessionCommand => v.session_input_buf.clear(),
                InputTarget::ChatComposer => v.oc.chat_composer.input.clear(),
                InputTarget::InlineCommand => v.ide_assist.inline_cmd_prompt.clear(),
                InputTarget::BrowserUrl => v.browser_tool.url.clear(),
                InputTarget::SettingsSearch => v.settings_desk.search.clear(),
                InputTarget::SchedulePrompt => v.tasks_tool.schedule_prompt.clear(),
                InputTarget::ScheduleCron => v.tasks_tool.schedule_cron.clear(),
                _ => {}
            }
            cx.notify();
        });
        vcx.run_until_parked();
        let _ = vcx.refresh();

        vcx.update(|window, cx| {
            view.update(cx, |v, cx| {
                v.replace_text_in_range(None, "hello", window, cx);
            });
        });

        let value = view.read_with(vcx, |v, _| match target {
            InputTarget::QuickOpen => v.workspace.quick_open_query.clone(),
            InputTarget::WorkspaceSearch => v.workspace.workspace_search_query.clone(),
            InputTarget::EditorFind => v.editor_find_buf.clone(),
            InputTarget::EditorLine => v.editor_line_buf.clone(),
            InputTarget::SessionCommand => v.session_input_buf.clone(),
            InputTarget::ChatComposer => v.oc.chat_composer.input.clone(),
            InputTarget::InlineCommand => v.ide_assist.inline_cmd_prompt.clone(),
            InputTarget::BrowserUrl => v.browser_tool.url.clone(),
            InputTarget::SettingsSearch => v.settings_desk.search.clone(),
            InputTarget::SchedulePrompt => v.tasks_tool.schedule_prompt.clone(),
            InputTarget::ScheduleCron => v.tasks_tool.schedule_cron.clone(),
            _ => String::new(),
        });
        assert_eq!(
            value, "hello",
            "EntityInputHandler IME input must commit into {target:?}"
        );
    }

    // Keystroke simulation on ChatComposer must insert exactly once (no double insertion).
    view.update(vcx, |v, cx| {
        assert!(
            v.focus_input(InputTarget::ChatComposer).is_ok(),
            "focus ChatComposer"
        );
        v.oc.chat_composer.input.clear();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    vcx.simulate_input("x");
    let once = view.read_with(vcx, |v, _| v.oc.chat_composer.input.clone());
    assert_eq!(once, "x", "simulate_input must insert exactly once");

    // Palette modal override.
    view.update(vcx, |v, cx| {
        v.palette_open = true;
        v.palette_query.clear();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            v.replace_text_in_range(None, "open", window, cx);
        });
    });
    let pal = view.read_with(vcx, |v, _| v.palette_query.clone());
    assert_eq!(pal, "open", "palette_open must receive IME input");

    // EditorCanvas (rope-backed TextBuffer).
    view.update(vcx, |v, cx| {
        v.palette_open = false;
        assert!(v.open_workspace_file("a.rs").is_ok(), "open a.rs");
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        assert!(
            v.focus_input(InputTarget::EditorCanvas).is_ok(),
            "focus EditorCanvas"
        );
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            v.replace_text_in_range(None, "Z", window, cx);
        });
    });
    let doc_text = view.read_with(vcx, |v, _| {
        v.workspace
            .active_doc
            .as_ref()
            .map(|d| {
                d.visible_lines(0, 1)
                    .into_iter()
                    .map(|(_, s)| s)
                    .collect::<String>()
            })
            .unwrap_or_default()
    });
    assert!(
        doc_text.contains('Z'),
        "EditorCanvas must receive committed IME text, got: {doc_text:?}"
    );

    // TerminalLive accepts IME preedit and commit without panic.
    view.update(vcx, |v, cx| {
        assert!(
            v.focus_input(InputTarget::TerminalLive).is_ok(),
            "focus TerminalLive"
        );
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            v.replace_text_in_range(None, "ls", window, cx);
        });
    });
    let (registered, registered_bounds, term_commit) = view.read_with(vcx, |v, _| {
        (
            v.ime_state.has_registered_bounds(),
            v.ime_state.registered_bounds(),
            v.ime_state.last_terminal_commit.clone(),
        )
    });
    // TODO(#1287): assert non-zero registered_bounds aligned to the active field once
    // window.handle_input moves off the zero-size root anchor.
    assert!(
        registered && registered_bounds.is_some(),
        "window.handle_input must register bounds during paint"
    );
    assert_eq!(
        term_commit.as_deref(),
        Some("ls"),
        "TerminalLive must record committed IME text"
    );

    // Verify shaped glyph metrics and IME caret containment inside field bounds.
    let audit = LayoutAudit::new(px(1.0));
    view.update(vcx, |v, cx| {
        assert!(
            v.focus_input(InputTarget::ChatComposer).is_ok(),
            "focus ChatComposer"
        );
        v.oc.chat_composer.input = "abcdef".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let elem = Bounds::new(point(px(10.0), px(20.0)), size(px(300.0), px(24.0)));
    let (b0, b1, idx_start, idx_end) = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            let b0 = must_some(
                v.bounds_for_range(0..1, elem, window, cx),
                "bounds for 0..1",
            );
            let b1 = must_some(
                v.bounds_for_range(1..2, elem, window, cx),
                "bounds for 1..2",
            );
            let idx_start = must_some(
                v.character_index_for_point(point(b0.origin.x, b0.origin.y + px(2.0)), window, cx),
                "char index at start",
            );
            let idx_end = must_some(
                v.character_index_for_point(
                    point(elem.origin.x + elem.size.width, b0.origin.y + px(2.0)),
                    window,
                    cx,
                ),
                "char index at end",
            );
            (b0, b1, idx_start, idx_end)
        })
    });
    audit.assert_ime_anchor_aligned(b0, elem, "ChatComposer range 0..1");
    audit.assert_ime_anchor_aligned(b1, elem, "ChatComposer range 1..2");
    audit.assert_disjoint(b0, b1, "ChatComposer glyph bounds 0..1 vs 1..2");
    assert!(
        b1.origin.x > b0.origin.x,
        "bounds_for_range must advance origin.x across characters: b0={b0:?} b1={b1:?}"
    );
    assert!(
        idx_end > idx_start,
        "character_index_for_point must distinguish line start ({idx_start}) vs end ({idx_end})"
    );

    // Verify IME caret alignment against painted `debug_bounds`.
    view.update(vcx, |v, cx| {
        assert!(
            v.open_tool(srx_kit::ToolId::Browser).is_ok(),
            "Browser tool must open"
        );
        assert!(
            v.focus_input(InputTarget::BrowserUrl).is_ok(),
            "BrowserUrl input must take focus"
        );
        v.browser_tool.url = "https://sharbh.dev".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let url_field = audit.require_bounds(vcx, "input-browser-url");
    let url_caret = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            must_some(
                v.bounds_for_range(0..1, url_field, window, cx),
                "BrowserUrl caret bounds",
            )
        })
    });
    audit.assert_ime_anchor_aligned(url_caret, url_field, "BrowserUrl painted field");

    // Approval capsule blocks IME input.
    view.update(vcx, |v, cx| {
        v.approval_capsule_open = true;
        v.oc.chat_composer.input = "keep".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let accepts =
        vcx.update(|window, cx| view.update(cx, |v, cx| v.accepts_text_input(window, cx)));
    assert!(!accepts, "approval_capsule_open must disable IME input");
    vcx.simulate_input("blocked");
    let kept = view.read_with(vcx, |v, _| v.oc.chat_composer.input.clone());
    let _ = std::fs::remove_dir_all(&ws);
    assert_eq!(kept, "keep", "approval_capsule_open must block IME commits");
}

proptest! {
    #[test]
    fn proptest_ime_utf16_and_headless_render_smoke(sample in ".*") {
        let len_u16 = utf16_len(&sample);
        let end_byte = utf16_to_byte_offset(&sample, len_u16);
        prop_assert_eq!(end_byte, sample.len());
        prop_assert_eq!(byte_to_utf16_offset(&sample, sample.len()), len_u16);
        let ime = TextInputImeState::default();
        prop_assert_eq!(ime.display_with_preedit(&sample), sample);
    }
}

#[test]
fn headless_render_smoke_across_viewports() {
    let audit = LayoutAudit::new(px(1.0));
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    let viewports = [
        (320.0, 240.0),
        (880.0, 560.0),
        (1024.0, 600.0),
        (1360.0, 860.0),
    ];
    let densities = [
        UiDensity::Compact,
        UiDensity::Normal,
        UiDensity::Comfortable,
    ];
    let modes = [WorkspaceMode::ThreadFirst, WorkspaceMode::IdeFull];

    for (w, h) in viewports {
        vcx.simulate_resize(size(px(w), px(h)));
        for density in densities {
            for mode in modes {
                view.update(vcx, |v, cx| {
                    assert!(
                        v.set_ui_density(density).is_ok(),
                        "density {density:?} must apply"
                    );
                    v.set_workspace_mode(mode);
                    v.close_overlays();
                    v.close_stage_overlay();
                    v.sidebar_collapsed = w < 880.0;
                    v.inspector_open = false;
                    cx.notify();
                });
                vcx.run_until_parked();
                let ctx = format!("{w}x{h}/{density:?}/{mode:?}");
                assert!(vcx.refresh().is_ok(), "render must succeed at {ctx}");

                let root = audit.require_bounds(vcx, "sharbh-desktop-root");
                audit.assert_stable(
                    root,
                    Bounds::new(point(px(0.0), px(0.0)), size(px(w), px(h))),
                    &format!("{ctx}: root"),
                );

                let titlebar = audit.require_bounds(vcx, "workbench-titlebar");
                let center = audit.require_bounds(vcx, "workbench-center-stage");
                let statusbar = audit.require_bounds(vcx, "workbench-statusbar");

                audit.assert_contained(titlebar, root, &format!("{ctx}: titlebar"));
                audit.assert_contained(center, root, &format!("{ctx}: center"));
                audit.assert_contained(statusbar, root, &format!("{ctx}: statusbar"));
                audit.assert_all_disjoint(
                    &[
                        ("titlebar", titlebar),
                        ("center", center),
                        ("statusbar", statusbar),
                    ],
                    &ctx,
                );

                let rail_visible = view.read_with(vcx, |v, _| !v.sidebar_collapsed);
                if rail_visible {
                    let rail = audit.require_bounds(vcx, "workbench-rail");
                    audit.assert_contained(rail, root, &format!("{ctx}: rail"));
                    audit.assert_all_disjoint(
                        &[
                            ("titlebar", titlebar),
                            ("rail", rail),
                            ("center", center),
                            ("statusbar", statusbar),
                        ],
                        &format!("{ctx} with rail"),
                    );
                }

                if w >= 880.0 {
                    audit.assert_min_width(center, px(320.0), &format!("{ctx}: center min width"));
                }

                // TODO(#1282): extend titlebar/statusbar containment below 1360 px and remove the
                // Comfortable+IdeFull trailing exemption once #1282 lands on main.
                if w >= 1360.0 {
                    let core_titlebar_ids = [
                        "btn-titlebar-palette",
                        "btn-mode-thread",
                        "btn-mode-ide",
                        "btn-titlebar-approval-beacon",
                    ];
                    let trailing_titlebar_ids = [
                        "btn-rail-toggle",
                        "btn-inspector-toggle",
                        "btn-titlebar-tools",
                        "btn-new-pty",
                        "btn-split-cycle",
                        "btn-settings-toggle",
                    ];
                    // TODO(#1282): IdeFull + Comfortable titlebar buttons overflow 1360 px before #1282.
                    let check_trailing_fit =
                        density != UiDensity::Comfortable || mode != WorkspaceMode::IdeFull;
                    let mut tb_items =
                        Vec::with_capacity(core_titlebar_ids.len() + trailing_titlebar_ids.len());
                    for id in core_titlebar_ids {
                        let b = audit.require_bounds(vcx, id);
                        audit.assert_contained(b, titlebar, &format!("{ctx}: {id} in titlebar"));
                        audit.assert_contained(b, root, &format!("{ctx}: {id} in root"));
                        tb_items.push((id, b));
                    }
                    for id in trailing_titlebar_ids {
                        let b = audit.require_bounds(vcx, id);
                        if check_trailing_fit {
                            audit.assert_contained(
                                b,
                                titlebar,
                                &format!("{ctx}: {id} in titlebar"),
                            );
                            audit.assert_contained(b, root, &format!("{ctx}: {id} in root"));
                        }
                        tb_items.push((id, b));
                    }
                    audit.assert_all_disjoint(&tb_items, &format!("{ctx}: titlebar controls"));

                    let status_ids = [
                        "status-trust-badge",
                        "status-problems-count",
                        "status-morph-chip",
                    ];
                    let mut sb_items = Vec::with_capacity(status_ids.len());
                    for id in status_ids {
                        let b = audit.require_bounds(vcx, id);
                        audit.assert_contained(b, statusbar, &format!("{ctx}: {id} in statusbar"));
                        audit.assert_contained(b, root, &format!("{ctx}: {id} in root"));
                        sb_items.push((id, b));
                    }
                    audit.assert_all_disjoint(&sb_items, &format!("{ctx}: statusbar controls"));
                }
            }
        }

        // Verify that the three-pane layout keeps center >= 320 px at >= 1024 px.
        // TODO(#1282): lower this threshold to 880 px once viewport width budgeting lands.
        if w >= 1024.0 {
            view.update(vcx, |v, cx| {
                assert!(
                    v.set_ui_density(UiDensity::Normal).is_ok(),
                    "Normal density must apply for three-pane check"
                );
                v.sidebar_collapsed = false;
                v.inspector_open = true;
                v.set_workspace_mode(WorkspaceMode::IdeFull);
                cx.notify();
            });
            vcx.run_until_parked();
            let ctx = format!("{w}x{h}/three-pane");
            assert!(
                vcx.refresh().is_ok(),
                "three-pane render must succeed at {ctx}"
            );
            let root = audit.require_bounds(vcx, "sharbh-desktop-root");
            let rail = audit.require_bounds(vcx, "workbench-rail");
            let center = audit.require_bounds(vcx, "workbench-center-stage");
            let inspector = audit.require_bounds(vcx, "workbench-inspector");
            audit.assert_contained(rail, root, &format!("{ctx}: rail"));
            audit.assert_contained(center, root, &format!("{ctx}: center"));
            audit.assert_contained(inspector, root, &format!("{ctx}: inspector"));
            audit.assert_min_width(center, px(320.0), &format!("{ctx}: center min width"));
            audit.assert_all_disjoint(
                &[("rail", rail), ("center", center), ("inspector", inspector)],
                &ctx,
            );
        }
    }
}

#[test]
fn morph_popover_renders_persists_surface_config_and_restores_focus_in_headless_gpui() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("srx-ui-gpui-morph-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok(), "create temp dir");
    let cfg_path = dir.join("config.toml");

    view.update(vcx, |v, cx| {
        v.active_input = InputTarget::ChatComposer;
        v.set_surface_config_path(Some(cfg_path.clone()));
        v.open_morph_popover();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok(), "morph popover render must succeed");
    let (is_open, active_input) =
        view.read_with(vcx, |v, _| (v.morph_popover_open, v.active_input));
    assert!(is_open, "morph popover must be open");
    assert_eq!(active_input, InputTarget::None);

    for (profile, pct, insp_tab) in [
        (srx_proto::FidelityProfile::Plain, 0, InspectorTab::Diff),
        (srx_proto::FidelityProfile::Solid, 20, InspectorTab::Plan),
        (srx_proto::FidelityProfile::Flat, 40, InspectorTab::Agents),
        (
            srx_proto::FidelityProfile::Balanced,
            60,
            InspectorTab::Plugins,
        ),
        (srx_proto::FidelityProfile::Layered, 80, InspectorTab::Diff),
        (srx_proto::FidelityProfile::Optical, 100, InspectorTab::Plan),
    ] {
        for mode in [
            srx_kit::WorkspaceMode::ThreadFirst,
            srx_kit::WorkspaceMode::IdeFull,
        ] {
            view.update(vcx, |v, cx| {
                v.inspector_open = true;
                v.inspector_tab = insp_tab;
                v.set_workspace_mode(mode);
                v.apply_morph_slider_change(false, pct, Some(profile));
                cx.notify();
            });
            vcx.run_until_parked();
            assert!(
                vcx.refresh().is_ok(),
                "morph sweep render must succeed for {profile:?} in {mode:?} ({insp_tab:?})"
            );
        }
    }

    view.update(vcx, |v, cx| {
        v.set_workspace_mode(srx_kit::WorkspaceMode::ThreadFirst);
        v.apply_morph_slider_change(false, 80, Some(srx_proto::FidelityProfile::Balanced));
        v.apply_backdrop_mode_change(srx_kit::BackdropMode::Opaque);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "post-change morph render must succeed"
    );

    let text = std::fs::read_to_string(&cfg_path).unwrap_or_else(|e| panic!("read cfg: {e}"));
    let parsed = srx_kit::read_user_global_surface_config_from_text(&text);
    assert_eq!(
        parsed.profile,
        Some(srx_kit::SurfaceProfilePref::Fixed(
            srx_proto::FidelityProfile::Balanced
        ))
    );
    assert_eq!(parsed.level_pct, Some(80));
    assert_eq!(parsed.backdrop_mode, Some(srx_kit::BackdropMode::Opaque));

    let handled = view.update(vcx, |v, cx| {
        let handled = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
        handled
    });
    assert!(handled, "escape must close morph popover");
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok(), "post-close render must succeed");
    let (is_open, active_input) =
        view.read_with(vcx, |v, _| (v.morph_popover_open, v.active_input));
    assert!(!is_open, "morph popover must be closed after escape");
    assert_eq!(active_input, InputTarget::ChatComposer);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn live_critical_pressure_push_triggers_gpui_yield_reclaim_and_flat_render() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    let push = srx_proto::UiPressurePush {
        seq: 10,
        pressure: srx_proto::PressureLevel::Critical,
        psi_some_avg10_bps: 3_000,
        available_bytes: 512 * 1024 * 1024,
        llm_active: true,
    };
    let (applied, ack_opt) = view.update(vcx, |v, cx| {
        v.shell.offscreen_targets.allocate(8 * 1024 * 1024);
        let res = v.apply_live_pressure_events(std::slice::from_ref(&push));
        cx.notify();
        res
    });
    assert_eq!(applied, 1);
    let ack = ack_opt.unwrap_or_else(|| panic!("expected critical pressure yield ack"));
    assert_eq!(ack.seq, 10);
    assert_eq!(ack.reclaimed_bytes, 8 * 1024 * 1024);
    assert_eq!(ack.active_profile, srx_proto::FidelityProfile::Flat);
    assert!(ack.effects_paused);
    let allocated_after = view.read_with(vcx, |v, _| v.shell.offscreen_targets.allocated_bytes());
    assert_eq!(allocated_after, 0);

    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "post-yield critical Flat render must succeed"
    );

    // Re-applying identical seq=10 push is deduplicated with no yield ack.
    let (dup_applied, dup_ack) = view.update(vcx, |v, _| v.apply_live_pressure_events(&[push]));
    assert_eq!(dup_applied, 0);
    assert!(dup_ack.is_none());
}

#[test]
fn quota_popover_renders_switches_window_persists_sidecar_and_closes_on_escape() {
    let dir = std::env::temp_dir().join(format!("srx-quota-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let mut cx = TestAppContext::single();
    let state_dir = dir.clone();
    let ws_dir = dir.clone();
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view = SharbhDesktopView::with_workspace_deferred(
            Some(state_dir),
            Some(ws_dir),
            false,
            ThemeId::SharbhDark,
            false,
        );
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();

    view.update(vcx, |v, cx| {
        let mut live = v.shell.live_state().clone();
        live.quota_summary = Some(srx_proto::QuotaSummaryResp {
            quota_revision: 5,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("a1b2c3d4e5f6".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 1,
            windows: vec![srx_proto::QuotaWindowStatusDto {
                account_fp: "a1b2c3d4e5f6".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work-seat".to_owned(),
                window_kind: "rolling_7d".to_owned(),
                billing_class: "quota_pack".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                source: "official_header".to_owned(),
                draining: true,
                limit_requests: Some(200),
                remaining_requests: Some(50),
                limit_tokens: Some(1_000_000),
                remaining_tokens: Some(250_000),
                reset_at_ns: None,
                staleness_ms: 19,
                updated_ns: 1_000,
            }],
        });
        live.pool_status = Some(srx_proto::PoolStatusResp {
            quota_revision: 5,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "a1b2c3d4e5f6".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work-seat".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "active".to_owned(),
                draining: true,
                reason_code: None,
                consecutive_faults: 1,
                weight: 100,
                token_epoch: 2,
                cooldown_until_ns: None,
                updated_ns: 1_000,
            }],
        });
        let _ = v.shell.apply_live_state_snapshot(live);
        assert!(v.focus_input(InputTarget::ChatComposer).is_ok());
        v.open_quota_popover();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "quota popover open render must succeed"
    );

    view.update(vcx, |v, cx| {
        v.select_quota_window("rolling_7d");
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "quota popover 7d render must succeed"
    );

    let sidecar = dir.join(srx_ui::QUOTA_PANEL_FILENAME);
    let saved = srx_ui::load_or_default_quota_panel_file(&sidecar)
        .unwrap_or_else(|e| panic!("load quota-panel sidecar: {e}"));
    assert_eq!(saved.selected_window, "rolling_7d");
    assert!(saved.popover_open);

    let handled = view.update(vcx, |v, cx| {
        let handled = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
        handled
    });
    assert!(handled, "escape must close quota popover");
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok(), "post-close render must succeed");
    let (is_open, active_input) =
        view.read_with(vcx, |v, _| (v.quota_panel.popover_open, v.active_input));
    assert!(!is_open, "quota popover must be closed after escape");
    assert_eq!(active_input, InputTarget::ChatComposer);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn quota_rotation_divider_and_exhausted_popover_render_in_headless_gpui() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(1_000_000_000);

    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::ThreadFirst);
        let mut live1 = v.shell.live_state().clone();
        live1.quota_summary = Some(srx_proto::QuotaSummaryResp {
            quota_revision: 1,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("fp1111111111".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: Vec::new(),
        });
        let _ = v.shell.apply_live_state_snapshot(live1);
        v.observe_quota_rotation();

        let mut live2 = v.shell.live_state().clone();
        live2.quota_summary = Some(srx_proto::QuotaSummaryResp {
            quota_revision: 2,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("fp2222222222".to_owned()),
            quarantined_accounts: 1,
            draining_accounts: 0,
            windows: Vec::new(),
        });
        live2.pool_status = Some(srx_proto::PoolStatusResp {
            quota_revision: 2,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "fp1111111111".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "quarantined".to_owned(),
                draining: false,
                reason_code: Some("429_rate_limit".to_owned()),
                consecutive_faults: 3,
                weight: 100,
                token_epoch: 1,
                cooldown_until_ns: Some(now_ns + 600_000_000_000),
                updated_ns: now_ns,
            }],
        });
        let _ = v.shell.apply_live_state_snapshot(live2);
        v.observe_quota_rotation();
        assert!(v.rotation_notice.is_some(), "expected rotation notice");
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "thread stage rotation divider render must succeed"
    );

    view.update(vcx, |v, cx| {
        let mut live3 = v.shell.live_state().clone();
        live3.pool_status = Some(srx_proto::PoolStatusResp {
            quota_revision: 3,
            accounts: vec![
                srx_proto::PoolAccountStatusDto {
                    account_fp: "fp1111111111".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "work".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "cooldown".to_owned(),
                    draining: false,
                    reason_code: Some("429_rate_limit".to_owned()),
                    consecutive_faults: 2,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: Some(now_ns + 900_000_000_000),
                    updated_ns: now_ns,
                },
                srx_proto::PoolAccountStatusDto {
                    account_fp: "fp2222222222".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "team".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "reauth_required".to_owned(),
                    draining: false,
                    reason_code: Some("401_expired".to_owned()),
                    consecutive_faults: 3,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: None,
                    updated_ns: now_ns,
                },
            ],
        });
        let _ = v.shell.apply_live_state_snapshot(live3);
        v.open_quota_popover();
        v.set_quota_override_scope(srx_ui::gpui_app::QuotaOverrideScope::NextTurn);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "exhausted quota popover render must succeed"
    );

    view.update(vcx, |v, cx| {
        v.pin_back_rotated_account();
        assert!(
            v.rotation_notice.as_ref().is_some_and(|n| n.dismissed),
            "pin back must dismiss rotation notice"
        );
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok(), "post-pin-back render must succeed");
}

#[test]
fn layout_audit_detects_containment_overlap_width_and_ime_violations() {
    let audit = LayoutAudit::new(px(1.0));
    let root = Bounds::new(point(px(0.0), px(0.0)), size(px(880.0), px(560.0)));
    let zero = Bounds::new(point(px(0.0), px(0.0)), size(px(0.0), px(0.0)));
    let flat_w = Bounds::new(point(px(10.0), px(10.0)), size(px(0.0), px(20.0)));
    let flat_h = Bounds::new(point(px(10.0), px(10.0)), size(px(20.0), px(0.0)));
    let neg_w = Bounds::new(point(px(50.0), px(10.0)), size(px(-10.0), px(20.0)));
    let nan_x = Bounds::new(point(px(f32::NAN), px(10.0)), size(px(40.0), px(20.0)));
    let inf_w = Bounds::new(point(px(10.0), px(10.0)), size(px(f32::INFINITY), px(20.0)));
    let valid = Bounds::new(point(px(10.0), px(10.0)), size(px(400.0), px(40.0)));
    let overflow_left = Bounds::new(point(px(-5.0), px(10.0)), size(px(120.0), px(28.0)));
    let overflow_top = Bounds::new(point(px(10.0), px(-5.0)), size(px(120.0), px(28.0)));
    let overflow_right = Bounds::new(point(px(800.0), px(10.0)), size(px(120.0), px(28.0)));
    let overflow_bottom = Bounds::new(point(px(10.0), px(540.0)), size(px(120.0), px(40.0)));
    let sibling_overlap = Bounds::new(point(px(390.0), px(10.0)), size(px(100.0), px(40.0)));
    let sibling_touch = Bounds::new(point(px(410.0), px(10.0)), size(px(100.0), px(40.0)));
    let sibling_eps_ok = Bounds::new(point(px(409.0), px(10.0)), size(px(100.0), px(40.0)));
    let sibling_eps_fail = Bounds::new(point(px(408.9), px(10.0)), size(px(100.0), px(40.0)));
    let sibling_below = Bounds::new(point(px(10.0), px(100.0)), size(px(100.0), px(40.0)));
    let narrow_center = Bounds::new(point(px(250.0), px(40.0)), size(px(280.0), px(496.0)));
    let shifted_x = Bounds::new(point(px(12.0), px(10.0)), size(px(400.0), px(40.0)));
    let shifted_y = Bounds::new(point(px(10.0), px(12.0)), size(px(400.0), px(40.0)));
    let shifted_w = Bounds::new(point(px(10.0), px(10.0)), size(px(402.0), px(40.0)));
    let shifted_h = Bounds::new(point(px(10.0), px(10.0)), size(px(400.0), px(42.0)));
    let caret_in = Bounds::new(point(px(18.0), px(14.0)), size(px(8.0), px(18.0)));
    let caret_out = Bounds::new(point(px(420.0), px(14.0)), size(px(8.0), px(18.0)));

    assert!(
        LayoutAudit::new(px(f32::NAN))
            .check_non_zero(valid, "nan eps")
            .is_err()
    );
    assert!(
        LayoutAudit::new(px(-1.0))
            .check_non_zero(valid, "neg eps")
            .is_err()
    );
    assert!(
        LayoutAudit::new(px(f32::INFINITY))
            .check_non_zero(valid, "inf eps")
            .is_err()
    );

    assert!(audit.check_non_zero(zero, "zero").is_err());
    assert!(audit.check_non_zero(flat_w, "flat_w").is_err());
    assert!(audit.check_non_zero(flat_h, "flat_h").is_err());
    assert!(audit.check_non_zero(neg_w, "neg_w").is_err());
    assert!(audit.check_non_zero(nan_x, "nan_x").is_err());
    assert!(audit.check_non_zero(inf_w, "inf_w").is_err());
    assert!(audit.check_non_zero(valid, "valid").is_ok());

    assert!(audit.check_contained(valid, root, "valid").is_ok());
    assert!(audit.check_contained(overflow_left, root, "left").is_err());
    assert!(audit.check_contained(overflow_top, root, "top").is_err());
    assert!(
        audit
            .check_contained(overflow_right, root, "right")
            .is_err()
    );
    assert!(
        audit
            .check_contained(overflow_bottom, root, "bottom")
            .is_err()
    );
    assert!(audit.check_contained(neg_w, root, "neg").is_err());
    assert!(audit.check_contained(nan_x, root, "nan").is_err());

    assert!(
        audit
            .check_disjoint(valid, sibling_overlap, "overlap")
            .is_err()
    );
    assert!(audit.check_disjoint(valid, sibling_touch, "touch").is_ok());
    assert!(
        audit
            .check_disjoint(valid, sibling_eps_ok, "eps ok")
            .is_ok()
    );
    assert!(
        audit
            .check_disjoint(valid, sibling_eps_fail, "eps fail")
            .is_err()
    );
    // NaN on X must fail even when Y is disjoint.
    assert!(
        audit
            .check_disjoint(nan_x, sibling_below, "nan disjoint y")
            .is_err()
    );
    assert!(
        audit
            .check_all_disjoint(&[("nan", nan_x)], "single nan")
            .is_err()
    );
    assert!(
        audit
            .check_all_disjoint(&[("a", valid), ("b", sibling_overlap)], "pair")
            .is_err()
    );

    assert!(
        audit
            .check_min_width(narrow_center, px(320.0), "narrow")
            .is_err()
    );
    assert!(audit.check_min_width(inf_w, px(320.0), "inf").is_err());
    assert!(audit.check_min_width(valid, px(320.0), "wide").is_ok());

    assert!(audit.check_stable(valid, shifted_x, "dx").is_err());
    assert!(audit.check_stable(valid, shifted_y, "dy").is_err());
    assert!(audit.check_stable(valid, shifted_w, "dw").is_err());
    assert!(audit.check_stable(valid, shifted_h, "dh").is_err());
    assert!(audit.check_stable(valid, valid, "stable").is_ok());

    assert!(
        audit
            .check_ime_anchor_aligned(zero, valid, "zero caret")
            .is_err()
    );
    assert!(
        audit
            .check_ime_anchor_aligned(caret_in, zero, "zero field")
            .is_err()
    );
    assert!(
        audit
            .check_ime_anchor_aligned(caret_out, valid, "outside")
            .is_err()
    );
    assert!(
        audit
            .check_ime_anchor_aligned(caret_in, valid, "aligned")
            .is_ok()
    );
}

#[test]
fn eval_overlay_applies_community_theme_and_passes_layout_audit() {
    let audit = LayoutAudit::new(px(1.0));
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    for community in [
        CommunityThemeId::TokyoNight,
        CommunityThemeId::CatppuccinMocha,
    ] {
        view.update(vcx, |v, cx| {
            v.shell.set_theme_ref(ThemeRef::Community(community), false);
            let mut gate = srx_kit::EvalGateView::new("sharbh.schema/v1", "cafe1234", 64);
            gate.record_case("case-1", "EvalOutput", true, "schema valid");
            v.eval_gate = gate;
            v.open_stage_overlay(MainStageOverlay::Eval);
            cx.notify();
        });
        vcx.run_until_parked();
        assert!(
            vcx.refresh().is_ok(),
            "Eval overlay render must succeed for {community:?}"
        );

        let (actual, expected, fallback) = view.read_with(vcx, |v, _| {
            (
                v.eval_overlay_chrome(),
                *v.shell.active_palette().chrome(),
                *v.shell.active_theme().chrome(),
            )
        });
        assert_eq!(actual, expected);
        assert_ne!(actual, fallback);

        let stage = audit.require_bounds(vcx, "workbench-center-stage");
        let panel = audit.require_bounds(vcx, "eval-gate-panel");
        let header = audit.require_bounds(vcx, "eval-grammar-header");
        let verdict = audit.require_bounds(vcx, "eval-gate-verdict");
        audit.assert_contained(panel, stage, "eval-gate-panel in center stage");
        audit.assert_contained(header, panel, "eval-grammar-header in panel");
        audit.assert_contained(verdict, panel, "eval-gate-verdict in panel");
        audit.assert_disjoint(header, verdict, "eval header vs verdict");
    }
}

#[test]
fn overlays_maintain_containment_and_click_isolation_across_viewports() {
    let audit = LayoutAudit::new(px(1.0));
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    for (w, h) in [(880.0, 560.0), (1024.0, 600.0), (1360.0, 860.0)] {
        vcx.simulate_resize(size(px(w), px(h)));
        vcx.run_until_parked();
        let _ = vcx.refresh();
        let root = audit.require_bounds(vcx, "sharbh-desktop-root");

        // Settings overlay fits inside viewport and keeps clicks inside card isolated.
        view.update(vcx, |v, cx| {
            v.close_overlays();
            v.open_settings();
            cx.notify();
        });
        vcx.run_until_parked();
        assert!(
            vcx.refresh().is_ok(),
            "Settings overlay render must succeed at {w}x{h}"
        );
        let set_card = audit.require_bounds(vcx, "settings-card");
        let set_app = audit.require_bounds(vcx, "set-sec-Appearance");
        audit.assert_contained(set_card, root, &format!("{w}x{h}: settings-card"));
        audit.assert_contained(set_app, set_card, &format!("{w}x{h}: set-sec-Appearance"));
        vcx.simulate_click(
            point(set_card.origin.x + px(40.0), set_card.origin.y + px(20.0)),
            Modifiers::none(),
        );
        vcx.run_until_parked();
        assert!(
            view.read_with(vcx, |v, _| v.settings_open),
            "click on settings-card header at {w}x{h} must not close Settings overlay"
        );

        // SafetyCapsule fits inside viewport, blocks Escape, and minimizes on button click.
        view.update(vcx, |v, cx| {
            v.close_overlays();
            v.open_approval_capsule();
            let _ = v.handle_key_input_full("escape", None, false, false, false, false);
            cx.notify();
        });
        vcx.run_until_parked();
        assert!(
            vcx.refresh().is_ok(),
            "SafetyCapsule render must succeed at {w}x{h}"
        );
        let cap_card = audit.require_bounds(vcx, "safety-capsule-card");
        let cap_min = audit.require_bounds(vcx, "capsule-btn-minimize");
        let cap_hint = audit.require_bounds(vcx, "capsule-esc-hint");
        audit.assert_contained(cap_card, root, &format!("{w}x{h}: safety-capsule-card"));
        audit.assert_contained(cap_min, cap_card, &format!("{w}x{h}: capsule-btn-minimize"));
        audit.assert_contained(cap_hint, cap_card, &format!("{w}x{h}: capsule-esc-hint"));
        audit.assert_disjoint(cap_min, cap_hint, &format!("{w}x{h}: cap_min vs cap_hint"));
        vcx.simulate_click(bounds_center(cap_min), Modifiers::none());
        vcx.run_until_parked();
        assert!(
            view.read_with(vcx, |v, _| !v.approval_capsule_open),
            "click on capsule-btn-minimize at {w}x{h} must minimize capsule"
        );
    }
}

#[test]
fn phase1_layout_audit_baseline_at_1360x860() {
    let audit = LayoutAudit::new(px(1.0));
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    let root = audit.require_bounds(vcx, "sharbh-desktop-root");
    audit.assert_stable(
        root,
        Bounds::new(point(px(0.0), px(0.0)), size(px(1360.0), px(860.0))),
        "sharbh-desktop-root at 1360x860",
    );

    let titlebar_ids = [
        "btn-titlebar-palette",
        "btn-mode-thread",
        "btn-mode-ide",
        "btn-titlebar-approval-beacon",
    ];
    let mut titlebar_bounds = Vec::with_capacity(titlebar_ids.len());
    for id in titlebar_ids {
        let b = audit.require_bounds(vcx, id);
        audit.assert_contained(b, root, id);
        titlebar_bounds.push((id, b));
    }
    audit.assert_all_disjoint(&titlebar_bounds, "phase1 titlebar baseline");

    // Palette overlay and first row selector.
    view.update(vcx, |v, cx| {
        v.open_palette();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let pal_card = audit.require_bounds(vcx, "palette-card");
    let pal_item_0 = audit.require_bounds(vcx, "pal-item-0");
    audit.assert_contained(pal_card, root, "palette-card");
    audit.assert_contained(pal_item_0, pal_card, "pal-item-0");

    // Settings overlay and Appearance nav selector.
    view.update(vcx, |v, cx| {
        v.close_overlays();
        v.open_settings();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let set_card = audit.require_bounds(vcx, "settings-card");
    let set_appearance = audit.require_bounds(vcx, "set-sec-Appearance");
    audit.assert_contained(set_card, root, "settings-card");
    audit.assert_contained(set_appearance, set_card, "set-sec-Appearance");

    // Safety capsule overlay and minimize control.
    view.update(vcx, |v, cx| {
        v.close_overlays();
        v.open_approval_capsule();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let cap_card = audit.require_bounds(vcx, "safety-capsule-card");
    let cap_min = audit.require_bounds(vcx, "capsule-btn-minimize");
    audit.assert_contained(cap_card, root, "safety-capsule-card");
    audit.assert_contained(cap_min, cap_card, "capsule-btn-minimize");
}

#[test]
fn wave3_tools_pill_and_progressive_editor_tab_strip_headless_e2e() {
    let ws = make_temp_workspace("wave3-tools-tabs");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));

    let tools_bounds = must_some(
        vcx.debug_bounds("btn-titlebar-tools"),
        "btn-titlebar-tools bounds recorded",
    );
    let settings_bounds = must_some(
        vcx.debug_bounds("btn-settings-toggle"),
        "btn-settings-toggle bounds recorded",
    );
    assert!(
        tools_bounds.origin.x + tools_bounds.size.width <= px(1360.0),
        "btn-titlebar-tools must fit inside 1360px titlebar, got {tools_bounds:?}"
    );
    assert!(
        settings_bounds.origin.x + settings_bounds.size.width <= px(1360.0),
        "btn-settings-toggle must fit inside 1360px titlebar, got {settings_bounds:?}"
    );
    vcx.simulate_click(bounds_center(tools_bounds), Modifiers::none());
    vcx.run_until_parked();
    let palette_opened = view.read_with(vcx, |v, _| v.palette_open);
    assert!(
        palette_opened,
        "clicking btn-titlebar-tools must open the command palette"
    );

    view.update(vcx, |v, cx| {
        v.close_overlays();
        v.set_workspace_mode(WorkspaceMode::ThreadFirst);
        assert!(v.open_workspace_file("a.rs").is_ok(), "open a.rs");
        v.close_stage_overlay();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let (palette_closed, strip_single) =
        view.read_with(vcx, |v, _| (!v.palette_open, v.show_editor_tab_strip()));
    assert!(palette_closed, "close_overlays must close the palette");
    assert!(
        !strip_single,
        "single clean buffer in ThreadFirst must hide the editor tab strip"
    );
    assert!(
        vcx.debug_bounds("code-tab-close-a.rs").is_none(),
        "code-tab-close-a.rs must not be rendered when tab strip is hidden"
    );

    view.update(vcx, |v, cx| {
        assert!(v.open_workspace_file("b.rs").is_ok(), "open b.rs");
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let strip_multi = view.read_with(vcx, |v, _| v.show_editor_tab_strip());
    assert!(
        strip_multi,
        "opening a second buffer must reveal the editor tab strip"
    );

    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(
        vcx.debug_bounds("code-tab-close-a.rs").is_some(),
        "code-tab-close-a.rs must be rendered when tab strip is visible in IdeFull"
    );

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn wave3_browser_and_media_right_drawer_render_headless_e2e() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let initial_tab = view.read_with(vcx, |v, _| v.active_stage_overlay);

    view.update(vcx, |v, cx| {
        assert!(v.open_tool(srx_kit::ToolId::Browser).is_ok());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(
        vcx.debug_bounds("insp-browser-body").is_some(),
        "insp-browser-body must render in right ToolDrawer"
    );
    let after_browser_tab = view.read_with(vcx, |v, _| v.active_stage_overlay);
    assert_eq!(
        after_browser_tab, initial_tab,
        "opening Browser tool in right drawer must not hijack active_tab"
    );

    view.update(vcx, |v, cx| {
        assert!(v.open_tool(srx_kit::ToolId::Media).is_ok());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(
        vcx.debug_bounds("insp-media-body").is_some(),
        "insp-media-body must render in right ToolDrawer"
    );
    let after_media_tab = view.read_with(vcx, |v, _| v.active_stage_overlay);
    assert_eq!(
        after_media_tab, initial_tab,
        "opening Media tool in right drawer must not hijack active_tab"
    );
}
