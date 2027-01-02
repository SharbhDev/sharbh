//! Integration tests for Prangri `b1326e80` shadcn kit Wave 2 composite models (`108/108` parity).

use srx_kit::{
    AlertDialogModel, AppSidebarModel, AttachmentCardModel, CalendarDate, CarouselPagerModel,
    ChatBubbleModel, ChatMarkerModel, ChatMessageModel, CodeBlockPaneModel, ContentCardModel,
    DatePickerFieldModel, DropdownMenuModel, HoverCardModel, ListItemRowModel, MAX_KIT_CHAT_BYTES,
    MAX_KIT_CHAT_ITEMS, MAX_KIT_CHROME_BYTES, MAX_KIT_MENU_ITEMS, MAX_KIT_NAV_BYTES,
    MAX_KIT_NAV_ITEMS, MenuBarModel, MessageScrollerModel, NavigationMenuModel,
    OverlayPopoverModel, QuestionnaireFormModel, TracePanelModel,
};

#[test]
fn shadcn_chrome_models_enforce_visibility_caps_and_wrapping() {
    let card = ContentCardModel::new(1, "Status", "All green");
    assert_eq!(card.widget_id(), 1);
    assert_eq!(card.format_summary(), "Status — All green");

    let mut alert = AlertDialogModel::new(2, "Delete", "Remove draft?", true);
    assert!(alert.is_open());
    assert!(alert.is_visible(false));
    assert!(!alert.is_visible(true));
    assert_eq!(alert.format_summary(), "[!] Delete Remove draft?");
    assert!(alert.confirm());
    assert!(!alert.is_open());
    assert!(!alert.confirm());
    assert_eq!(alert.format_summary(), "[CLOSED]");
    alert.set_open(true);
    assert!(alert.dismiss());
    assert!(!alert.is_open());

    let many: Vec<String> = (0..32).map(|i| format!("item-{i}")).collect();
    let mut dd = DropdownMenuModel::new(3, "File", many.clone(), false);
    assert_eq!(dd.items().len(), MAX_KIT_MENU_ITEMS);
    assert_eq!(dd.format_summary(), "File");
    assert!(dd.toggle_open());
    assert_eq!(dd.format_summary(), "File > item-0");
    assert_eq!(dd.step(-1), MAX_KIT_MENU_ITEMS - 1);
    assert_eq!(dd.step(1), 0);
    assert!(dd.dismiss());
    assert!(!dd.is_open());

    let mut mb = MenuBarModel::new(4, "Edit", vec!["Undo".into(), "Redo".into()], true);
    assert_eq!(mb.step(1), 1);
    assert_eq!(mb.selected_item(), Some("Redo"));

    let mut nav = NavigationMenuModel::new(5, "Docs", Vec::new(), true);
    assert_eq!(nav.step(1), 0);
    assert_eq!(nav.selected_item(), None);

    let mut hover = HoverCardModel::new(6, "User", "Maintainer", false);
    assert_eq!(hover.format_summary(), "");
    hover.set_open(true);
    assert_eq!(hover.format_summary(), "User: Maintainer");

    let mut pop = OverlayPopoverModel::new(7, "Info", "Details", true);
    assert!(pop.is_visible(false));
    assert!(!pop.is_visible(true));
    assert_eq!(pop.format_summary(), "Info: Details");
    assert!(!pop.toggle_open());
    assert_eq!(pop.format_summary(), "");
    pop.set_open(true);
    assert!(pop.dismiss());
}

#[test]
fn shadcn_nav_models_enforce_collapse_bounds_and_dates() {
    let items: Vec<String> = (0..32).map(|i| format!("nav-{i}")).collect();
    let mut sidebar = AppSidebarModel::new(10, "Workspace", items.clone());
    assert_eq!(sidebar.items().len(), MAX_KIT_NAV_ITEMS);
    assert_eq!(sidebar.format_summary(), "Workspace: nav-0");
    assert_eq!(sidebar.step(-1), MAX_KIT_NAV_ITEMS - 1);
    assert!(sidebar.select(2));
    assert!(!sidebar.select(MAX_KIT_NAV_ITEMS));
    assert_eq!(sidebar.active_item(), Some("nav-2"));
    assert!(sidebar.toggle_collapsed());
    assert_eq!(sidebar.format_summary(), "Workspace [collapsed]");

    let mut pager = CarouselPagerModel::new(11, "Tour", items);
    assert_eq!(pager.slides().len(), MAX_KIT_NAV_ITEMS);
    assert_eq!(pager.format_summary(), "Tour (1/16): nav-0");
    assert_eq!(pager.step(-1), MAX_KIT_NAV_ITEMS - 1);
    assert!(pager.select(1));
    assert_eq!(pager.current_slide(), Some("nav-1"));
    assert_eq!(
        CarouselPagerModel::new(12, "Empty", Vec::new()).format_summary(),
        "Empty (0/0)"
    );

    let mut picker = DatePickerFieldModel::new(13, "Due", CalendarDate::new(2027, 1, 2));
    assert_eq!(picker.format_summary(), "Due 2027-01-02");
    assert!(picker.toggle_open());
    assert!(picker.is_open());
    picker.set_date(CalendarDate::new(2027, 2, 14));
    assert_eq!(picker.format_summary(), "Due 2027-02-14");

    let row = ListItemRowModel::new(14, "Build", "Passed");
    assert_eq!(row.format_summary(), "Build — Passed");
}

#[test]
fn shadcn_chat_models_cover_prefixes_clamping_and_caps() {
    assert_eq!(ChatMessageModel::new(20, "hi").format_summary(), "hi");
    assert_eq!(ChatBubbleModel::new(21, "hi").format_summary(), "> hi");
    assert_eq!(
        AttachmentCardModel::new(22, "a.rs").format_summary(),
        "[FILE] a.rs"
    );
    assert_eq!(ChatMarkerModel::new(23, "now").format_summary(), "* now");
    assert_eq!(
        CodeBlockPaneModel::new(24, "fn main() {}").format_summary(),
        "fn main() {}"
    );
    assert_eq!(
        TracePanelModel::new(25, "ok").format_summary(),
        "[TRACE] ok"
    );

    let msgs: Vec<String> = (0..32).map(|i| format!("m-{i}")).collect();
    let mut scroller = MessageScrollerModel::new(26, "Log", msgs.clone());
    assert_eq!(scroller.messages().len(), MAX_KIT_CHAT_ITEMS);
    assert_eq!(scroller.format_summary(), "Log: m-0");
    assert_eq!(scroller.scroll_up(), 0);
    assert_eq!(scroller.scroll_down(), 1);
    assert_eq!(scroller.set_offset(999), MAX_KIT_CHAT_ITEMS - 1);
    assert_eq!(scroller.current_message(), Some("m-15"));

    let mut form = QuestionnaireFormModel::new(27, "Intake", msgs);
    assert_eq!(form.questions().len(), MAX_KIT_CHAT_ITEMS);
    assert_eq!(form.prev_question(), 0);
    assert_eq!(form.next_question(), 1);
    assert_eq!(form.format_summary(), "Intake: m-1");
}

#[test]
fn shadcn_wave2_models_scrub_ansi_bidi_and_k_inv_12_secrets() {
    let split_sk = "sk-li\u{200B}ve-1234567890abcdef1234567890";
    let ghp = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
    let hostile = format!("\x1b[31mOK\x1b[0m\x1b]0;t\x07\u{202E}X\x1b {split_sk} {ghp}");

    assert_eq!(
        ContentCardModel::new(30, "a".repeat(MAX_KIT_CHROME_BYTES + 32), "b")
            .title()
            .len(),
        MAX_KIT_CHROME_BYTES
    );
    assert_eq!(
        ListItemRowModel::new(31, "a".repeat(MAX_KIT_NAV_BYTES + 32), "b")
            .title()
            .len(),
        MAX_KIT_NAV_BYTES
    );
    assert_eq!(
        ChatMessageModel::new(32, "a".repeat(MAX_KIT_CHAT_BYTES + 32))
            .text()
            .len(),
        MAX_KIT_CHAT_BYTES
    );

    let card = ContentCardModel::new(33, &hostile, &hostile);
    let alert = AlertDialogModel::new(34, &hostile, &hostile, true);
    let menu = DropdownMenuModel::new(35, &hostile, vec![hostile.clone()], true);
    let sidebar = AppSidebarModel::new(36, &hostile, vec![hostile.clone()]);
    let row = ListItemRowModel::new(37, &hostile, &hostile);
    let trace = TracePanelModel::new(38, &hostile);
    let q = QuestionnaireFormModel::new(39, &hostile, vec![hostile.clone()]);

    for text in [
        card.title(),
        card.body(),
        alert.title(),
        alert.body(),
        menu.label(),
        menu.selected_item().unwrap_or(""),
        sidebar.label(),
        sidebar.active_item().unwrap_or(""),
        row.title(),
        row.detail(),
        trace.text(),
        q.title(),
        q.current_question().unwrap_or(""),
    ] {
        assert!(!text.contains('\x1b'), "leaked ESC: {text:?}");
        assert!(!text.contains('\u{202E}'), "leaked BiDi RLO: {text:?}");
        assert!(!text.contains('\u{200B}'), "leaked ZWSP: {text:?}");
        assert!(!text.contains("1234567890abcdef"), "leaked sk-: {text:?}");
        assert!(!text.contains("ghp_1234567890"), "leaked ghp_: {text:?}");
    }
}
