//! Code-level Prangri shadcn kit navigation composite models (`b1326e80` Wave 2).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, `wasm32`-clean, and zero Cargo edge into `./prangri/`.

use crate::catalog_batch7::CalendarDate;
use crate::controls::sanitize_scrubbed_bounded;

/// Hard upper bound on UTF-8 bytes retained for kit navigation text.
pub const MAX_KIT_NAV_BYTES: usize = 256;

/// Hard upper bound on items or slides retained in one navigation model.
pub const MAX_KIT_NAV_ITEMS: usize = 16;

fn sanitize_nav_items(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .take(MAX_KIT_NAV_ITEMS)
        .map(|item| sanitize_scrubbed_bounded(&item, MAX_KIT_NAV_BYTES))
        .collect()
}

/// Collapsible application sidebar model capped at [`MAX_KIT_NAV_ITEMS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppSidebarModel {
    widget_id: u64,
    label: String,
    items: Vec<String>,
    active: usize,
    collapsed: bool,
    focused: bool,
}

impl AppSidebarModel {
    /// Creates a sanitized [`AppSidebarModel`].
    #[must_use]
    pub fn new(widget_id: u64, label: impl Into<String>, items: Vec<String>) -> Self {
        Self {
            widget_id,
            label: sanitize_scrubbed_bounded(&label.into(), MAX_KIT_NAV_BYTES),
            items: sanitize_nav_items(items),
            active: 0,
            collapsed: false,
            focused: false,
        }
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    #[must_use]
    pub fn items(&self) -> &[String] {
        &self.items
    }

    #[must_use]
    pub const fn active_index(&self) -> usize {
        self.active
    }

    #[must_use]
    pub fn active_item(&self) -> Option<&str> {
        self.items.get(self.active).map(String::as_str)
    }

    #[must_use]
    pub const fn is_collapsed(&self) -> bool {
        self.collapsed
    }

    pub fn set_collapsed(&mut self, collapsed: bool) {
        self.collapsed = collapsed;
    }

    pub fn toggle_collapsed(&mut self) -> bool {
        self.collapsed = !self.collapsed;
        self.collapsed
    }

    pub fn select(&mut self, index: usize) -> bool {
        if index >= self.items.len() {
            return false;
        }
        self.active = index;
        true
    }

    pub fn step(&mut self, delta: i32) -> usize {
        let len = self.items.len();
        if len == 0 {
            return 0;
        }
        let next = (self.active as i64 + i64::from(delta)).rem_euclid(len as i64) as usize;
        self.active = next;
        next
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    /// Formats the sidebar summary reflecting collapse state.
    #[must_use]
    pub fn format_summary(&self) -> String {
        if self.collapsed {
            format!("{} [collapsed]", self.label)
        } else {
            let current = self.active_item().unwrap_or("");
            format!("{}: {current}", self.label)
        }
    }
}

/// Carousel pager model capped at [`MAX_KIT_NAV_ITEMS`] slides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarouselPagerModel {
    widget_id: u64,
    label: String,
    slides: Vec<String>,
    index: usize,
    focused: bool,
}

impl CarouselPagerModel {
    /// Creates a sanitized [`CarouselPagerModel`].
    #[must_use]
    pub fn new(widget_id: u64, label: impl Into<String>, slides: Vec<String>) -> Self {
        Self {
            widget_id,
            label: sanitize_scrubbed_bounded(&label.into(), MAX_KIT_NAV_BYTES),
            slides: sanitize_nav_items(slides),
            index: 0,
            focused: false,
        }
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    #[must_use]
    pub fn slides(&self) -> &[String] {
        &self.slides
    }

    #[must_use]
    pub const fn index(&self) -> usize {
        self.index
    }

    #[must_use]
    pub fn current_slide(&self) -> Option<&str> {
        self.slides.get(self.index).map(String::as_str)
    }

    pub fn select(&mut self, index: usize) -> bool {
        if index >= self.slides.len() {
            return false;
        }
        self.index = index;
        true
    }

    pub fn step(&mut self, delta: i32) -> usize {
        let len = self.slides.len();
        if len == 0 {
            return 0;
        }
        let next = (self.index as i64 + i64::from(delta)).rem_euclid(len as i64) as usize;
        self.index = next;
        next
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    /// Formats the carousel position and current slide label.
    #[must_use]
    pub fn format_summary(&self) -> String {
        if self.slides.is_empty() {
            format!("{} (0/0)", self.label)
        } else {
            let slide = self.current_slide().unwrap_or("");
            format!(
                "{} ({}/{}): {slide}",
                self.label,
                self.index + 1,
                self.slides.len()
            )
        }
    }
}

/// Date picker field model backed by [`CalendarDate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatePickerFieldModel {
    widget_id: u64,
    label: String,
    date: CalendarDate,
    open: bool,
    focused: bool,
}

impl DatePickerFieldModel {
    /// Creates a sanitized [`DatePickerFieldModel`].
    #[must_use]
    pub fn new(widget_id: u64, label: impl Into<String>, date: CalendarDate) -> Self {
        Self {
            widget_id,
            label: sanitize_scrubbed_bounded(&label.into(), MAX_KIT_NAV_BYTES),
            date,
            open: false,
            focused: false,
        }
    }

    #[must_use]
    pub const fn widget_id(&self) -> u64 {
        self.widget_id
    }

    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    #[must_use]
    pub const fn date(&self) -> CalendarDate {
        self.date
    }

    pub fn set_date(&mut self, date: CalendarDate) {
        self.date = date;
    }

    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.open
    }

    pub fn set_open(&mut self, open: bool) {
        self.open = open;
    }

    pub fn toggle_open(&mut self) -> bool {
        self.open = !self.open;
        self.open
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    /// Formats the label and ISO-8601 date string.
    #[must_use]
    pub fn format_summary(&self) -> String {
        format!(
            "{} {:04}-{:02}-{:02}",
            self.label, self.date.year, self.date.month, self.date.day
        )
    }
}

/// Compact list item row model with sanitized title and detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListItemRowModel {
    widget_id: u64,
    title: String,
    detail: String,
    focused: bool,
}

impl ListItemRowModel {
    /// Creates a sanitized [`ListItemRowModel`].
    #[must_use]
    pub fn new(widget_id: u64, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            widget_id,
            title: sanitize_scrubbed_bounded(&title.into(), MAX_KIT_NAV_BYTES),
            detail: sanitize_scrubbed_bounded(&detail.into(), MAX_KIT_NAV_BYTES),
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
    pub fn detail(&self) -> &str {
        &self.detail
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    /// Formats title and detail together.
    #[must_use]
    pub fn format_summary(&self) -> String {
        format!("{} — {}", self.title, self.detail)
    }
}
