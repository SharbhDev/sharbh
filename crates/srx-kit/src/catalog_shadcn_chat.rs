//! Code-level Prangri shadcn kit chat, code, questionnaire, and trace models (`b1326e80` Wave 2).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, `wasm32`-clean, and zero Cargo edge into `./prangri/`.

use crate::controls::sanitize_scrubbed_bounded;

/// Hard upper bound on UTF-8 bytes retained for kit chat text.
pub const MAX_KIT_CHAT_BYTES: usize = 512;

/// Hard upper bound on messages or questions retained in one chat model.
pub const MAX_KIT_CHAT_ITEMS: usize = 16;

fn sanitize_chat_items(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .take(MAX_KIT_CHAT_ITEMS)
        .map(|item| sanitize_scrubbed_bounded(&item, MAX_KIT_CHAT_BYTES))
        .collect()
}

macro_rules! kit_text_model {
    ($name:ident, $doc:literal, $prefix:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name {
            widget_id: u64,
            text: String,
        }

        impl $name {
            /// Creates a sanitized text model bounded to [`MAX_KIT_CHAT_BYTES`].
            #[must_use]
            pub fn new(widget_id: u64, text: impl Into<String>) -> Self {
                Self {
                    widget_id,
                    text: sanitize_scrubbed_bounded(&text.into(), MAX_KIT_CHAT_BYTES),
                }
            }

            #[must_use]
            pub const fn widget_id(&self) -> u64 {
                self.widget_id
            }

            #[must_use]
            pub fn text(&self) -> &str {
                &self.text
            }

            /// Formats the text with its canonical non-color prefix.
            #[must_use]
            pub fn format_summary(&self) -> String {
                format!("{}{}", $prefix, self.text)
            }
        }
    };
}

kit_text_model!(ChatMessageModel, "Chat message model.", "");
kit_text_model!(ChatBubbleModel, "Chat bubble model.", "> ");
kit_text_model!(
    AttachmentCardModel,
    "File attachment card model.",
    "[FILE] "
);
kit_text_model!(ChatMarkerModel, "Chat timeline marker model.", "* ");
kit_text_model!(CodeBlockPaneModel, "Code block display model.", "");
kit_text_model!(TracePanelModel, "Trace status panel model.", "[TRACE] ");

/// Scrollable chat message list model capped at [`MAX_KIT_CHAT_ITEMS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageScrollerModel {
    widget_id: u64,
    label: String,
    messages: Vec<String>,
    offset: usize,
    focused: bool,
}

impl MessageScrollerModel {
    /// Creates a sanitized [`MessageScrollerModel`].
    #[must_use]
    pub fn new(widget_id: u64, label: impl Into<String>, messages: Vec<String>) -> Self {
        Self {
            widget_id,
            label: sanitize_scrubbed_bounded(&label.into(), MAX_KIT_CHAT_BYTES),
            messages: sanitize_chat_items(messages),
            offset: 0,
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
    pub fn messages(&self) -> &[String] {
        &self.messages
    }

    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    #[must_use]
    pub fn current_message(&self) -> Option<&str> {
        self.messages.get(self.offset).map(String::as_str)
    }

    pub fn scroll_down(&mut self) -> usize {
        if self.messages.is_empty() {
            self.offset = 0;
        } else {
            self.offset = (self.offset + 1).min(self.messages.len() - 1);
        }
        self.offset
    }

    pub fn scroll_up(&mut self) -> usize {
        self.offset = self.offset.saturating_sub(1);
        self.offset
    }

    pub fn set_offset(&mut self, offset: usize) -> usize {
        if self.messages.is_empty() {
            self.offset = 0;
        } else {
            self.offset = offset.min(self.messages.len() - 1);
        }
        self.offset
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    /// Formats the scroller label and current visible message.
    #[must_use]
    pub fn format_summary(&self) -> String {
        let current = self.current_message().unwrap_or("");
        format!("{}: {current}", self.label)
    }
}

/// Multi-question form model capped at [`MAX_KIT_CHAT_ITEMS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuestionnaireFormModel {
    widget_id: u64,
    title: String,
    questions: Vec<String>,
    index: usize,
    focused: bool,
}

impl QuestionnaireFormModel {
    /// Creates a sanitized [`QuestionnaireFormModel`].
    #[must_use]
    pub fn new(widget_id: u64, title: impl Into<String>, questions: Vec<String>) -> Self {
        Self {
            widget_id,
            title: sanitize_scrubbed_bounded(&title.into(), MAX_KIT_CHAT_BYTES),
            questions: sanitize_chat_items(questions),
            index: 0,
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
    pub fn questions(&self) -> &[String] {
        &self.questions
    }

    #[must_use]
    pub const fn index(&self) -> usize {
        self.index
    }

    #[must_use]
    pub fn current_question(&self) -> Option<&str> {
        self.questions.get(self.index).map(String::as_str)
    }

    pub fn next_question(&mut self) -> usize {
        if self.questions.is_empty() {
            self.index = 0;
        } else {
            self.index = (self.index + 1).min(self.questions.len() - 1);
        }
        self.index
    }

    pub fn prev_question(&mut self) -> usize {
        self.index = self.index.saturating_sub(1);
        self.index
    }

    #[must_use]
    pub const fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
    }

    /// Formats the form title and active question.
    #[must_use]
    pub fn format_summary(&self) -> String {
        let q = self.current_question().unwrap_or("");
        format!("{}: {q}", self.title)
    }
}
