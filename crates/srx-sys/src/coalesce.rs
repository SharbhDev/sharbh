//! Debounced filesystem event coalescer deduplicating paths in sorted order.

use crate::EventCoalescer;
use std::collections::BTreeSet;

/// Default coalescing window: `75 ms`.
pub const DEFAULT_COALESCE_WINDOW_NS: i64 = 75_000_000;
/// Maximum unique pending paths buffered before forcing a flush.
pub const MAX_COALESCE_PENDING_PATHS: usize = 65_536;
/// Maximum UTF-8 byte length accepted for one pending relative path.
pub const MAX_COALESCE_PATH_BYTES: usize = 4_096;

fn is_disallowed_path_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn is_valid_coalesce_path(rel_path: &str) -> bool {
    !rel_path.is_empty()
        && rel_path.len() <= MAX_COALESCE_PATH_BYTES
        && rel_path.trim() == rel_path
        && !rel_path.chars().any(is_disallowed_path_char)
        && !rel_path.split(['/', '\\']).any(|seg| seg == "..")
}

/// Batches rapid relative-path changes and flushes sorted unique paths per window.
#[derive(Debug, Clone)]
pub struct DefaultEventCoalescer {
    window_ns: i64,
    first_event_ns: Option<i64>,
    pending: BTreeSet<String>,
}

impl Default for DefaultEventCoalescer {
    fn default() -> Self {
        Self::new(DEFAULT_COALESCE_WINDOW_NS)
    }
}

impl DefaultEventCoalescer {
    /// Creates a coalescer with the given debounce window in nanoseconds (clamped to `>= 0`).
    pub const fn new(window_ns: i64) -> Self {
        let clamped = if window_ns < 0 { 0 } else { window_ns };
        Self {
            window_ns: clamped,
            first_event_ns: None,
            pending: BTreeSet::new(),
        }
    }

    /// Flushes all pending paths immediately in sorted order.
    pub fn flush(&mut self) -> Vec<String> {
        self.first_event_ns = None;
        core::mem::take(&mut self.pending).into_iter().collect()
    }
}

impl EventCoalescer for DefaultEventCoalescer {
    fn push_path(&mut self, rel_path: String, now_ns: i64) -> Vec<String> {
        if !is_valid_coalesce_path(&rel_path) {
            return Vec::new();
        }
        let start = match self.first_event_ns {
            Some(prev) if now_ns < prev => {
                // Re-anchor window start on backward clock step so events never stall.
                self.first_event_ns = Some(now_ns);
                now_ns
            }
            Some(prev) => prev,
            None => {
                self.first_event_ns = Some(now_ns);
                now_ns
            }
        };
        self.pending.insert(rel_path);
        if now_ns.saturating_sub(start) >= self.window_ns
            || self.pending.len() >= MAX_COALESCE_PENDING_PATHS
        {
            self.flush()
        } else {
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reanchors_on_clock_regression_and_drops_unsafe_paths() {
        let mut coalescer = DefaultEventCoalescer::new(100);
        let huge = "a".repeat(MAX_COALESCE_PATH_BYTES + 1);
        for bad in [
            "",
            " a.rs",
            "../etc/passwd",
            "a\\..\\b",
            "a\u{202E}b.rs",
            "a\u{E0041}b.rs",
            "a\x00b.rs",
            huge.as_str(),
        ] {
            assert!(coalescer.push_path(bad.to_owned(), 1_000).is_empty());
        }
        assert!(coalescer.flush().is_empty());

        // Start at a future-skewed timestamp, then step backward; window must still fire.
        assert!(coalescer.push_path("b.rs".to_owned(), 10_000).is_empty());
        assert!(coalescer.push_path("a.rs".to_owned(), 1_000).is_empty());
        assert_eq!(
            coalescer.push_path("c.rs".to_owned(), 1_100),
            vec!["a.rs".to_owned(), "b.rs".to_owned(), "c.rs".to_owned()]
        );
    }
}
