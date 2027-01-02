//! Code-level Prangri shadcn kit chrome composite models (`b1326e80` Wave 2).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, `wasm32`-clean, and zero Cargo edge into `./prangri/`.

use crate::controls::sanitize_scrubbed_bounded;

/// Hard upper bound on UTF-8 bytes retained for kit chrome text.
pub const MAX_KIT_CHROME_BYTES: usize = 512;

/// Hard upper bound on items retained inside one kit menu widget.
pub const MAX_KIT_MENU_ITEMS: usize = 16;

fn sanitize_menu_items(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .take(MAX_KIT_MENU_ITEMS)
        .map(|item| sanitize_scrubbed_bounded(&item, MAX_KIT_CHROME_BYTES))
        .collect()
}

/// Content card composite model with sanitized title and body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentCardModel {
    widget_id: u64,
    title: String,
    body: String,
}

impl ContentCardModel {
    /// Creates a sanitized [`ContentCardModel`].
    #[must_use]
    pub fn new(widget_id: u64, title: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            widget_id,
            title: sanitize_scrubbed_bounded(&title.into(), MAX_KIT_CHROME_BYTES),
            body: sanitize_scrubbed_bounded(&body.into(), MAX_KIT_CHROME_BYTES),
        }
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }

    /// Formats title and body together.
    #[must_use]
    pub fn format_summary(&self) -> String {
        format!("{} — {}", self.title, self.body)
    }
}

/// Confirmation alert dialog model suppressed when `safety_sealed` is active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertDialogModel {
    widget_id: u64,
    title: String,
    body: String,
    open: bool,
    focused: bool,
}

impl AlertDialogModel {
    /// Creates a sanitized [`AlertDialogModel`].
    #[must_use]
    pub fn new(
        widget_id: u64,
        title: impl Into<String>,
        body: impl Into<String>,
        open: bool,
    ) -> Self {
        Self {
            widget_id,
            title: sanitize_scrubbed_bounded(&title.into(), MAX_KIT_CHROME_BYTES),
            body: sanitize_scrubbed_bounded(&body.into(), MAX_KIT_CHROME_BYTES),
            open,
            focused: false,
        }
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }

    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.open
    }

    #[must_use]
    pub const fn is_visible(&self, safety_sealed: bool) -> bool {
        self.open && !safety_sealed
    }

    pub fn set_open(&mut self, open: bool) {
        self.open = open;
    }

    /// Confirms and closes the dialog, returning `true` if it was open.
    pub fn confirm(&mut self) -> bool {
        let was_open = self.open;
        self.open = false;
        was_open
    }

    /// Dismisses and closes the dialog, returning `true` if it was open.
    pub fn dismiss(&mut self) -> bool {
        let was_open = self.open;
        self.open = false;
        was_open
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    /// Formats dialog summary or `[CLOSED]` when closed.
    #[must_use]
    pub fn format_summary(&self) -> String {
        if !self.open {
            "[CLOSED]".to_owned()
        } else {
            format!("[!] {} {}", self.title, self.body)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct KitMenuState {
    widget_id: u64,
    label: String,
    items: Vec<String>,
    selected: usize,
    open: bool,
    focused: bool,
}

impl KitMenuState {
    fn new(widget_id: u64, label: impl Into<String>, items: Vec<String>, open: bool) -> Self {
        Self {
            widget_id,
            label: sanitize_scrubbed_bounded(&label.into(), MAX_KIT_CHROME_BYTES),
            items: sanitize_menu_items(items),
            selected: 0,
            open,
            focused: false,
        }
    }

    fn selected_item(&self) -> Option<&str> {
        self.items.get(self.selected).map(String::as_str)
    }

    fn toggle_open(&mut self) -> bool {
        self.open = !self.open;
        self.open
    }

    fn dismiss(&mut self) -> bool {
        let was_open = self.open;
        self.open = false;
        was_open
    }

    fn step(&mut self, delta: i32) -> usize {
        let len = self.items.len();
        if len == 0 {
            return 0;
        }
        let next = (self.selected as i64 + i64::from(delta)).rem_euclid(len as i64) as usize;
        self.selected = next;
        next
    }

    fn format_summary(&self) -> String {
        if self.open {
            let current = self.selected_item().unwrap_or("");
            format!("{} > {current}", self.label)
        } else {
            self.label.clone()
        }
    }
}

macro_rules! kit_menu_model {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name {
            inner: KitMenuState,
        }

        impl $name {
            /// Creates a sanitized menu model capped at [`MAX_KIT_MENU_ITEMS`].
            #[must_use]
            pub fn new(
                widget_id: u64,
                label: impl Into<String>,
                items: Vec<String>,
                open: bool,
            ) -> Self {
                Self {
                    inner: KitMenuState::new(widget_id, label, items, open),
                }
            }

            #[must_use]
            pub const fn widget_id(&self) -> u64 {
                self.inner.widget_id
            }

            #[must_use]
            pub fn label(&self) -> &str {
                &self.inner.label
            }

            #[must_use]
            pub fn items(&self) -> &[String] {
                &self.inner.items
            }

            #[must_use]
            pub const fn selected_index(&self) -> usize {
                self.inner.selected
            }

            #[must_use]
            pub fn selected_item(&self) -> Option<&str> {
                self.inner.selected_item()
            }

            #[must_use]
            pub const fn is_open(&self) -> bool {
                self.inner.open
            }

            pub fn set_open(&mut self, open: bool) {
                self.inner.open = open;
            }

            pub fn toggle_open(&mut self) -> bool {
                self.inner.toggle_open()
            }

            pub fn dismiss(&mut self) -> bool {
                self.inner.dismiss()
            }

            pub fn step(&mut self, delta: i32) -> usize {
                self.inner.step(delta)
            }

            #[must_use]
            pub const fn is_focused(&self) -> bool {
                self.inner.focused
            }

            pub fn set_focused(&mut self, focused: bool) {
                self.inner.focused = focused;
            }

            #[must_use]
            pub fn format_summary(&self) -> String {
                self.inner.format_summary()
            }
        }
    };
}

kit_menu_model!(DropdownMenuModel, "Dropdown menu composite model.");
kit_menu_model!(MenuBarModel, "Horizontal menubar composite model.");
kit_menu_model!(NavigationMenuModel, "Navigation menu composite model.");

/// Hover preview card model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoverCardModel {
    widget_id: u64,
    title: String,
    body: String,
    open: bool,
}

impl HoverCardModel {
    /// Creates a sanitized [`HoverCardModel`].
    #[must_use]
    pub fn new(
        widget_id: u64,
        title: impl Into<String>,
        body: impl Into<String>,
        open: bool,
    ) -> Self {
        Self {
            widget_id,
            title: sanitize_scrubbed_bounded(&title.into(), MAX_KIT_CHROME_BYTES),
            body: sanitize_scrubbed_bounded(&body.into(), MAX_KIT_CHROME_BYTES),
            open,
        }
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }

    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.open
    }

    pub fn set_open(&mut self, open: bool) {
        self.open = open;
    }

    /// Formats hover card content when open, else returns an empty string.
    #[must_use]
    pub fn format_summary(&self) -> String {
        if !self.open {
            String::new()
        } else {
            format!("{}: {}", self.title, self.body)
        }
    }
}

/// Overlay popover model suppressed when `safety_sealed` is active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayPopoverModel {
    widget_id: u64,
    title: String,
    body: String,
    open: bool,
    focused: bool,
}

impl OverlayPopoverModel {
    /// Creates a sanitized [`OverlayPopoverModel`].
    #[must_use]
    pub fn new(
        widget_id: u64,
        title: impl Into<String>,
        body: impl Into<String>,
        open: bool,
    ) -> Self {
        Self {
            widget_id,
            title: sanitize_scrubbed_bounded(&title.into(), MAX_KIT_CHROME_BYTES),
            body: sanitize_scrubbed_bounded(&body.into(), MAX_KIT_CHROME_BYTES),
            open,
            focused: false,
        }
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }

    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.open
    }

    #[must_use]
    pub const fn is_visible(&self, safety_sealed: bool) -> bool {
        self.open && !safety_sealed
    }

    pub fn set_open(&mut self, open: bool) {
        self.open = open;
    }

    pub fn toggle_open(&mut self) -> bool {
        self.open = !self.open;
        self.open
    }

    pub fn dismiss(&mut self) -> bool {
        let was_open = self.open;
        self.open = false;
        was_open
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    /// Formats popover content when open, else returns an empty string.
    #[must_use]
    pub fn format_summary(&self) -> String {
        if !self.open {
            String::new()
        } else {
            format!("{}: {}", self.title, self.body)
        }
    }
}
