//! Pure-Rust LRU memory-budget manager for per-worktree LSP servers (`specs/agent.md` §1.3).

use crate::store::is_bidi_override;
use crate::types::{
    DEFAULT_LSP_BUDGET_BYTES, IndexError, LspPool, MAX_LSP_BUDGET_BYTES, MAX_LSP_ENTRIES,
};
use async_trait::async_trait;
use std::collections::VecDeque;
use std::sync::Mutex;

const MAX_LSP_ID_BYTES: usize = 256;

#[derive(Debug, Clone)]
struct LspEntry {
    key: (String, String),
    rss_bytes: u64,
}

fn is_disallowed_lsp_char(c: char) -> bool {
    char::is_control(c)
        || c.is_whitespace()
        || is_bidi_override(c)
        || matches!(
            c,
            '/' | '\\'
                | '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{206A}'..='\u{206F}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn validate_lsp_id(value: &str, field: &str) -> Result<(), IndexError> {
    if value.is_empty()
        || value.len() > MAX_LSP_ID_BYTES
        || value.trim() != value
        || value.contains("..")
        || value.chars().any(is_disallowed_lsp_char)
    {
        return Err(IndexError::InvalidInput(format!(
            "{field} must be 1..={MAX_LSP_ID_BYTES} bytes and free of whitespace, traversal, control, or invisible characters"
        )));
    }
    Ok(())
}

/// Thread-safe LRU pool clamping configured budgets to `400 MiB..=2 GiB`.
pub struct DefaultLspPool {
    budget_bytes: u64,
    entries: Mutex<VecDeque<LspEntry>>,
}

impl Default for DefaultLspPool {
    fn default() -> Self {
        Self::new(DEFAULT_LSP_BUDGET_BYTES)
    }
}

impl DefaultLspPool {
    /// Creates an LRU pool with a budget clamped to `DEFAULT_LSP_BUDGET_BYTES..=MAX_LSP_BUDGET_BYTES`.
    pub fn new(budget_bytes: u64) -> Self {
        Self {
            budget_bytes: budget_bytes.clamp(DEFAULT_LSP_BUDGET_BYTES, MAX_LSP_BUDGET_BYTES),
            entries: Mutex::new(VecDeque::new()),
        }
    }

    /// Returns the clamped pool RSS budget in bytes.
    pub const fn budget_bytes(&self) -> u64 {
        self.budget_bytes
    }

    /// Updates recorded RSS for one `(language, worktree_id)` entry.
    pub fn record_rss(
        &self,
        language: &str,
        worktree_id: &str,
        rss_bytes: u64,
    ) -> Result<(), IndexError> {
        validate_lsp_id(language, "language")?;
        validate_lsp_id(worktree_id, "worktree_id")?;
        let key = (language.to_owned(), worktree_id.to_owned());
        let mut guard = self.entries.lock().map_err(|_| IndexError::Storage {
            detail: "lsp pool lock poisoned".to_owned(),
        })?;
        if let Some(pos) = guard.iter().position(|e| e.key == key)
            && let Some(mut entry) = guard.remove(pos)
        {
            entry.rss_bytes = rss_bytes;
            guard.push_back(entry);
            return Ok(());
        }
        if guard.len() >= MAX_LSP_ENTRIES {
            return Err(IndexError::LspBudgetExceeded);
        }
        guard.push_back(LspEntry { key, rss_bytes });
        Ok(())
    }

    /// Returns the number of tracked LSP entries.
    pub fn entry_count(&self) -> usize {
        self.entries.lock().map(|g| g.len()).unwrap_or(0)
    }
}

#[async_trait]
impl LspPool for DefaultLspPool {
    async fn touch(&self, language: &str, worktree_id: &str) -> Result<(), IndexError> {
        validate_lsp_id(language, "language")?;
        validate_lsp_id(worktree_id, "worktree_id")?;
        let key = (language.to_owned(), worktree_id.to_owned());
        let mut guard = self.entries.lock().map_err(|_| IndexError::Storage {
            detail: "lsp pool lock poisoned".to_owned(),
        })?;
        if let Some(pos) = guard.iter().position(|e| e.key == key) {
            if let Some(entry) = guard.remove(pos) {
                guard.push_back(entry);
            }
        } else {
            if guard.len() >= MAX_LSP_ENTRIES {
                return Err(IndexError::LspBudgetExceeded);
            }
            guard.push_back(LspEntry { key, rss_bytes: 0 });
        }
        Ok(())
    }

    async fn evict_lru_to_budget(&self, max_bytes: u64) -> Result<u32, IndexError> {
        let target = max_bytes.min(self.budget_bytes);
        let mut guard = self.entries.lock().map_err(|_| IndexError::Storage {
            detail: "lsp pool lock poisoned".to_owned(),
        })?;
        let mut total: u64 = guard
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.rss_bytes));
        let mut evicted = 0u32;
        while total > target {
            let Some(oldest) = guard.pop_front() else {
                break;
            };
            total = total.saturating_sub(oldest.rss_bytes);
            evicted = evicted.saturating_add(1);
        }
        Ok(evicted)
    }

    fn total_rss_bytes(&self) -> u64 {
        self.entries
            .lock()
            .map(|g| {
                g.iter()
                    .fold(0u64, |acc, e| acc.saturating_add(e.rss_bytes))
            })
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_whitespace_traversal_and_unicode_tag_lsp_ids() {
        let pool = DefaultLspPool::default();
        for bad in [
            " rust",
            "rust ",
            "rust analyzer",
            "../wt",
            "a/b",
            "a\\b",
            "rust\u{E0041}",
            "rust\u{00AD}",
        ] {
            assert!(
                pool.record_rss(bad, "wt-1", 10).is_err(),
                "expected rejection for language {bad:?}"
            );
            assert!(
                pool.record_rss("rust", bad, 10).is_err(),
                "expected rejection for worktree_id {bad:?}"
            );
        }
        assert!(pool.record_rss("rust-analyzer", "wt:1", 10).is_ok());
    }
}
