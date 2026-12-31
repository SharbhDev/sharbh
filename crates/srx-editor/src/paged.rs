//! Read-only positional window pager for `>= 100 MiB` `LargeFileMode` inspection (`FF-175`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero `memmap2`, and `wasm32`-clean via injected
//! [`PagedReader`]. Checks [`FileFingerprint`] on each page fault so external truncation or
//! replacement fails closed with [`PagedError::ExternalChange`].

use regex::Regex;
use srx_proto::ByteOffset;
use std::collections::VecDeque;
use std::ops::Range;
use thiserror::Error;

/// Fixed page size (`64 KiB`).
pub const PAGER_PAGE_BYTES: usize = 65_536;

/// Default Desktop LRU page-cache budget (`8 MiB`).
pub const PAGER_LRU_DESKTOP_BYTES: usize = 8 * 1024 * 1024;

/// Default SSH TUI LRU page-cache budget (`2 MiB`).
pub const PAGER_LRU_TUI_BYTES: usize = 2 * 1024 * 1024;

/// Maximum overlap width used when streaming regex search across page boundaries (`64 KiB`).
pub const PAGER_SEARCH_OVERLAP_BYTES: usize = 65_536;

/// Hard upper bound on bytes returned by a single [`PagedBuffer::read_bytes`] call (`16 MiB`).
pub const MAX_PAGED_READ_BYTES: usize = 16 * 1024 * 1024;

/// Hard upper bound on the LRU cache budget configured via [`PagedBuffer::open`] (`64 MiB`).
pub const MAX_PAGER_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Hard upper bound on matches emitted by [`PagedBuffer::search_regex_streaming`].
pub const MAX_PAGED_SEARCH_MATCHES: usize = 10_000;

/// Cross-platform identity snapshot checked on each page fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFingerprint {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i128,
}

/// Errors emitted by [`PagedReader`] and [`PagedBuffer`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PagedError {
    #[error("paged I/O error: {0}")]
    Io(String),
    #[error("file changed on disk during paged read")]
    ExternalChange {
        expected: FileFingerprint,
        actual: FileFingerprint,
    },
    #[error("paged read offset {offset} exceeds file size {size}")]
    OutOfBounds { offset: u64, size: u64 },
    #[error("paged window contains no valid UTF-8 slice")]
    InvalidUtf8,
}

/// Host-supplied positional file reader (`wasm32`-clean boundary).
pub trait PagedReader: Send + Sync {
    fn fingerprint(&self) -> Result<FileFingerprint, PagedError>;
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, PagedError>;
}

/// Match emitted by [`PagedBuffer::search_regex_streaming`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PagedSearchMatch {
    pub range: Range<ByteOffset>,
}

struct CachedPage {
    page_index: u64,
    bytes: Vec<u8>,
}

/// Safe read-only paged buffer with bounded LRU cache and fail-closed staleness detection.
pub struct PagedBuffer<R: PagedReader> {
    reader: R,
    fingerprint: FileFingerprint,
    page_bytes: usize,
    max_cache_bytes: usize,
    cache_bytes: usize,
    /// Ordered from least-recently-used (`front`) to most-recently-used (`back`).
    pages: VecDeque<CachedPage>,
}

impl<R: PagedReader> PagedBuffer<R> {
    /// Opens a read-only paged buffer pinned to the initial [`FileFingerprint`].
    pub fn open(reader: R, max_cache_bytes: usize) -> Result<Self, PagedError> {
        let fingerprint = reader.fingerprint()?;
        let page_bytes = PAGER_PAGE_BYTES;
        Ok(Self {
            reader,
            fingerprint,
            page_bytes,
            max_cache_bytes: max_cache_bytes.clamp(page_bytes, MAX_PAGER_CACHE_BYTES),
            cache_bytes: 0,
            pages: VecDeque::new(),
        })
    }

    /// Returns the pinned [`FileFingerprint`].
    pub const fn fingerprint(&self) -> FileFingerprint {
        self.fingerprint
    }

    /// Returns total bytes currently held in the LRU page cache.
    pub const fn cached_bytes(&self) -> usize {
        self.cache_bytes
    }

    /// Returns the configured LRU cache cap in bytes.
    pub const fn max_cache_bytes(&self) -> usize {
        self.max_cache_bytes
    }

    /// Returns the number of cached pages.
    pub fn cached_pages(&self) -> usize {
        self.pages.len()
    }

    /// Reads exact byte range `offset..offset + len` through the bounded LRU cache.
    pub fn read_bytes(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, PagedError> {
        if offset > self.fingerprint.size {
            return Err(PagedError::OutOfBounds {
                offset,
                size: self.fingerprint.size,
            });
        }
        let available = self.fingerprint.size.saturating_sub(offset);
        let want = (len.min(MAX_PAGED_READ_BYTES) as u64).min(available) as usize;
        if want == 0 {
            return Ok(Vec::new());
        }

        let mut out = Vec::with_capacity(want);
        let mut cursor = offset;
        let end = offset.saturating_add(want as u64);
        let page_u64 = self.page_bytes as u64;

        while cursor < end {
            let page_idx = cursor / page_u64;
            let in_page = (cursor % page_u64) as usize;
            let page_data = self.fetch_page(page_idx)?;
            if in_page >= page_data.len() {
                break;
            }
            let take = (page_data.len() - in_page).min((end - cursor) as usize);
            out.extend_from_slice(&page_data[in_page..in_page + take]);
            cursor = cursor.saturating_add(take as u64);
        }

        Ok(out)
    }

    /// Reads a UTF-8 window trimmed cleanly at leading and trailing code-point boundaries.
    ///
    /// Returns `(start_byte_offset, utf8_text)`.
    pub fn read_utf8_window(
        &mut self,
        offset: u64,
        len: usize,
    ) -> Result<(u64, String), PagedError> {
        let raw = self.read_bytes(offset, len)?;
        if raw.is_empty() {
            return Ok((offset, String::new()));
        }

        let lead = trim_leading_utf8_continuations(&raw);
        let body = &raw[lead..];
        let valid_end = trim_trailing_incomplete_utf8(body);
        let slice = &body[..valid_end];
        let text = std::str::from_utf8(slice)
            .map_err(|_| PagedError::InvalidUtf8)?
            .to_owned();
        Ok((offset.saturating_add(lead as u64), text))
    }

    /// Streams linear-time regex matches across the whole file with `128 KiB` windows that
    /// advance by `64 KiB` ([`PAGER_SEARCH_OVERLAP_BYTES`]).
    ///
    /// Each window also reads up to `4` bytes before its start, so `\b` and multi-line `^` see
    /// the real previous char. A non-final window keeps only matches that start in its first
    /// `64 KiB` and that end before the window end. A match that touches the window end restarts
    /// the next window at the match start. A restarted window never restarts again, so the scan
    /// reads at most about `2 * size / 64 KiB` windows. Results agree with a whole-file
    /// `find_iter` when no match is longer than the overlap. A longer match can come back shorter
    /// or clipped at a window end. An end assertion such as `$` or `\z` can also match at a
    /// window end. That range can be one that a whole-file `find_iter` never returns, and it can
    /// clip the true match after it.
    pub fn search_regex_streaming(
        &mut self,
        re: &Regex,
        max_matches: usize,
    ) -> Result<Vec<PagedSearchMatch>, PagedError> {
        let max_matches = max_matches.min(MAX_PAGED_SEARCH_MATCHES);
        let size = self.fingerprint.size;
        if max_matches == 0 || size == 0 {
            return Ok(Vec::new());
        }
        let chunk_size = self.page_bytes.saturating_mul(2);
        let overlap = PAGER_SEARCH_OVERLAP_BYTES.min(chunk_size / 2);
        let step = chunk_size.saturating_sub(overlap).max(1) as u64;

        let mut results = Vec::new();
        let mut last_end: Option<u64> = None;
        let mut pos = 0u64;
        // A window that a restart opens never restarts again, so the window count stays bounded.
        let mut restarted = false;

        while pos < size && results.len() < max_matches {
            // `read_utf8_window` trims the context bytes to the first char start.
            let ctx = pos.saturating_sub(4);
            let read_len = chunk_size.saturating_add((pos - ctx) as usize);
            let (win_start, text) = self.read_utf8_window(ctx, read_len)?;
            let win_end = win_start.saturating_add(text.len() as u64);
            let final_window = ctx.saturating_add(read_len as u64) >= size;
            let mid = pos.saturating_add(step);
            let mut at = usize::try_from(pos.saturating_sub(win_start))
                .map_or(text.len(), |offset| offset.min(text.len()));
            while !text.is_char_boundary(at) {
                at += 1;
            }
            let mut next = mid;
            let mut restart = false;
            while let Some(m) = re.find_at(&text, at) {
                let abs_start = win_start.saturating_add(m.start() as u64);
                let abs_end = win_start.saturating_add(m.end() as u64);
                if m.is_empty() && last_end == Some(abs_end) {
                    // Same rule as `find_iter`: no empty match directly after the previous match.
                    match text.get(m.end()..).and_then(|rest| rest.chars().next()) {
                        Some(ch) => {
                            at = m.end() + ch.len_utf8();
                            continue;
                        }
                        None => break,
                    }
                }
                if !final_window {
                    if abs_start >= mid {
                        break;
                    }
                    if abs_end >= win_end && abs_start > pos && !restarted {
                        next = abs_start;
                        restart = true;
                        break;
                    }
                }
                results.push(PagedSearchMatch {
                    range: ByteOffset(abs_start)..ByteOffset(abs_end),
                });
                last_end = Some(abs_end);
                if results.len() >= max_matches {
                    break;
                }
                at = m.end();
            }
            if final_window {
                break;
            }
            restarted = restart;
            pos = next.max(last_end.unwrap_or(0));
        }

        results.sort_by_key(|m| (m.range.start.0, m.range.end.0));
        Ok(results)
    }

    fn fetch_page(&mut self, page_index: u64) -> Result<&[u8], PagedError> {
        // Verify file identity on every page fault so truncation fails closed.
        let actual = self.reader.fingerprint()?;
        if actual != self.fingerprint {
            return Err(PagedError::ExternalChange {
                expected: self.fingerprint,
                actual,
            });
        }

        if let Some(pos) = self.pages.iter().position(|p| p.page_index == page_index) {
            if let Some(page) = self.pages.remove(pos) {
                self.pages.push_back(page);
            }
            return self
                .pages
                .back()
                .map(|p| p.bytes.as_slice())
                .ok_or_else(|| PagedError::Io("cache entry vanished".to_owned()));
        }

        let offset = page_index.saturating_mul(self.page_bytes as u64);
        let remaining = self.fingerprint.size.saturating_sub(offset);
        let to_read = (self.page_bytes as u64).min(remaining) as usize;
        let mut buf = vec![0u8; to_read];
        let mut filled = 0usize;
        while filled < to_read {
            let remaining_slot = to_read - filled;
            let n = self
                .reader
                .read_at(offset.saturating_add(filled as u64), &mut buf[filled..])?;
            if n == 0 {
                return Err(PagedError::Io(format!(
                    "unexpected EOF reading page {page_index}: read {filled} of {to_read} bytes"
                )));
            }
            if n > remaining_slot {
                return Err(PagedError::Io(format!(
                    "reader over-read on page {page_index}: reported {n} bytes for {remaining_slot}-byte slice"
                )));
            }
            filled += n;
        }
        buf.truncate(filled);

        let page_len = buf.len();
        while self.cache_bytes.saturating_add(page_len) > self.max_cache_bytes {
            let Some(evicted) = self.pages.pop_front() else {
                break;
            };
            self.cache_bytes = self.cache_bytes.saturating_sub(evicted.bytes.len());
        }
        self.cache_bytes = self.cache_bytes.saturating_add(page_len);
        self.pages.push_back(CachedPage {
            page_index,
            bytes: buf,
        });

        self.pages
            .back()
            .map(|p| p.bytes.as_slice())
            .ok_or_else(|| PagedError::Io("cache insert failed".to_owned()))
    }
}

fn trim_leading_utf8_continuations(raw: &[u8]) -> usize {
    let mut i = 0usize;
    while i < raw.len() && i < 3 && (raw[i] & 0b1100_0000) == 0b1000_0000 {
        i += 1;
    }
    i
}

fn trim_trailing_incomplete_utf8(raw: &[u8]) -> usize {
    let len = raw.len();
    if len == 0 {
        return 0;
    }
    let check_back = len.min(4);
    for k in 1..=check_back {
        let b = raw[len - k];
        if (b & 0b1100_0000) == 0b1000_0000 {
            continue;
        }
        let expected = if b < 0x80 {
            1
        } else if (b & 0b1110_0000) == 0b1100_0000 {
            2
        } else if (b & 0b1111_0000) == 0b1110_0000 {
            3
        } else if (b & 0b1111_1000) == 0b1111_0000 {
            4
        } else {
            return len;
        };
        return if k < expected { len - k } else { len };
    }
    len
}

/// Deterministic in-memory [`PagedReader`] for unit tests and `wasm32` environments.
#[derive(Debug, Clone)]
pub struct MemoryPagedReader {
    bytes: Vec<u8>,
    fingerprint: FileFingerprint,
}

impl MemoryPagedReader {
    /// Wraps `bytes` with an initial synthetic [`FileFingerprint`].
    pub fn new(bytes: Vec<u8>, dev: u64, ino: u64, mtime_ns: i128) -> Self {
        let size = bytes.len() as u64;
        Self {
            bytes,
            fingerprint: FileFingerprint {
                dev,
                ino,
                size,
                mtime_ns,
            },
        }
    }

    /// Simulates external truncation/modification for staleness tests.
    pub fn replace_bytes(&mut self, new_bytes: Vec<u8>, new_mtime_ns: i128) {
        self.fingerprint.size = new_bytes.len() as u64;
        self.fingerprint.mtime_ns = new_mtime_ns;
        self.bytes = new_bytes;
    }
}

impl PagedReader for MemoryPagedReader {
    fn fingerprint(&self) -> Result<FileFingerprint, PagedError> {
        Ok(self.fingerprint)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, PagedError> {
        let start = usize::try_from(offset).map_err(|_| PagedError::OutOfBounds {
            offset,
            size: self.fingerprint.size,
        })?;
        if start >= self.bytes.len() {
            return Ok(0);
        }
        let take = buf.len().min(self.bytes.len() - start);
        buf[..take].copy_from_slice(&self.bytes[start..start + take]);
        Ok(take)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paged_lru_enforces_cap_and_reads_utf8_boundaries() {
        let mut data = String::new();
        for i in 0..8_000 {
            data.push_str(&format!("line-{i:04} émoji=🦀\n"));
        }
        let reader = MemoryPagedReader::new(data.into_bytes(), 1, 2, 100);
        let mut pager = match PagedBuffer::open(reader, PAGER_PAGE_BYTES * 2) {
            Ok(p) => p,
            Err(err) => panic!("open failed: {err}"),
        };
        let (start, win) = match pager.read_utf8_window(PAGER_PAGE_BYTES as u64 - 1, 128) {
            Ok(v) => v,
            Err(err) => panic!("window failed: {err}"),
        };
        assert!(start >= PAGER_PAGE_BYTES as u64 - 1);
        assert!(!win.is_empty());
        assert!(pager.cached_bytes() <= PAGER_PAGE_BYTES * 2);
    }

    #[test]
    fn paged_reader_fails_closed_on_external_truncation() {
        let reader = MemoryPagedReader::new(vec![b'a'; PAGER_PAGE_BYTES * 3], 1, 7, 10);
        let mut pager = match PagedBuffer::open(reader, PAGER_PAGE_BYTES * 2) {
            Ok(p) => p,
            Err(err) => panic!("open failed: {err}"),
        };
        let _ = pager.read_bytes(0, 16);
        pager.reader.replace_bytes(vec![b'b'; 128], 20);
        let err = pager.read_bytes(PAGER_PAGE_BYTES as u64, 16);
        assert!(matches!(err, Err(PagedError::ExternalChange { .. })));
    }

    #[test]
    fn paged_streaming_regex_deduplicates_overlap_matches() {
        let mut bytes = vec![b'.'; PAGER_PAGE_BYTES + 128];
        let pos = PAGER_PAGE_BYTES - 10;
        bytes[pos..pos + 8].copy_from_slice(b"user=abc");
        let reader = MemoryPagedReader::new(bytes, 1, 3, 50);
        let mut pager = match PagedBuffer::open(reader, PAGER_PAGE_BYTES * 4) {
            Ok(p) => p,
            Err(err) => panic!("open failed: {err}"),
        };
        let re = match Regex::new(r"user=(\w+)") {
            Ok(r) => r,
            Err(err) => panic!("regex failed: {err}"),
        };
        let hits = match pager.search_regex_streaming(&re, 100) {
            Ok(h) => h,
            Err(err) => panic!("search failed: {err}"),
        };
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].range.start.0, pos as u64);
    }

    /// Searches `text` with a small page size, so windows are `2 * page_bytes` bytes long.
    fn small_page_spans(text: &str, page_bytes: usize, pattern: &str) -> Vec<(u64, u64)> {
        let reader = MemoryPagedReader::new(text.as_bytes().to_vec(), 1, 4, 60);
        let mut pager = match PagedBuffer::open(reader, PAGER_PAGE_BYTES) {
            Ok(p) => p,
            Err(err) => panic!("open failed: {err}"),
        };
        pager.page_bytes = page_bytes;
        pager.max_cache_bytes = page_bytes * 8;
        let re = match Regex::new(pattern) {
            Ok(r) => r,
            Err(err) => panic!("regex {pattern} failed: {err}"),
        };
        match pager.search_regex_streaming(&re, MAX_PAGED_SEARCH_MATCHES) {
            Ok(hits) => hits
                .iter()
                .map(|m| (m.range.start.0, m.range.end.0))
                .collect(),
            Err(err) => panic!("search {pattern} failed: {err}"),
        }
    }

    fn whole_text_spans(text: &str, pattern: &str) -> Vec<(u64, u64)> {
        match Regex::new(pattern) {
            Ok(re) => re
                .find_iter(text)
                .map(|m| (m.start() as u64, m.end() as u64))
                .collect(),
            Err(err) => panic!("regex {pattern} failed: {err}"),
        }
    }

    #[test]
    fn paged_streaming_regex_keeps_full_match_that_crosses_window_end() {
        // Page `16` gives windows `[0, 32)`, `[16, 48)`, and so on. The run crosses `32`.
        let mut text = "b".repeat(128);
        text.replace_range(24..40, &"a".repeat(16));
        assert_eq!(small_page_spans(&text, 16, "a+"), vec![(24, 40)]);
    }

    #[test]
    fn paged_streaming_regex_returns_no_overlapping_tail_at_window_start() {
        // The run crosses the second window start at `16`.
        let mut text = "b".repeat(128);
        text.replace_range(10..22, &"a".repeat(12));
        assert_eq!(small_page_spans(&text, 16, "a+"), vec![(10, 22)]);
    }

    #[test]
    fn paged_streaming_regex_restarts_window_at_long_match_start() {
        // The run starts in the first half of window `[0, 32)` and crosses its end.
        let mut text = "b".repeat(128);
        text.replace_range(8..36, &"a".repeat(28));
        assert_eq!(small_page_spans(&text, 16, "a+"), vec![(8, 36)]);
    }

    #[test]
    fn paged_streaming_regex_checks_word_boundary_at_window_start() {
        // `foo` starts at the second window start `16`, directly after an `x`.
        let mut text = "x".repeat(96);
        text.replace_range(16..19, "foo");
        assert_eq!(
            small_page_spans(&text, 16, r"\bfoo"),
            Vec::<(u64, u64)>::new()
        );
        assert_eq!(
            small_page_spans(&text, 16, r"(?m)^foo"),
            Vec::<(u64, u64)>::new()
        );
        assert_eq!(small_page_spans(&text, 16, r"^x"), vec![(0, 1)]);
        assert_eq!(small_page_spans(&text, 16, "xfoo"), vec![(15, 19)]);
        // A real word boundary at the window start still matches.
        text.replace_range(15..16, " ");
        assert_eq!(small_page_spans(&text, 16, r"\bfoo"), vec![(16, 19)]);
    }

    #[test]
    fn paged_streaming_regex_matches_whole_text_search_on_short_matches() {
        let mut text = String::new();
        for i in 0..40 {
            text.push_str(&format!("w{i} héllo 🦀{i}é\nfoo{i},"));
        }
        for pattern in [r"\w+", r"(?m)^\w+", r"\bfoo\d", "é+|🦀", r"\d*", ""] {
            assert_eq!(
                small_page_spans(&text, 16, pattern),
                whole_text_spans(&text, pattern),
                "{pattern}"
            );
        }
    }

    #[test]
    fn paged_streaming_regex_end_anchor_restarts_stay_bounded() {
        // An odd-length end-anchored pattern can match from every other byte of the run.
        let text = "a".repeat(512 * 1024 + 77);
        for pattern in ["a(?:aa)*$", r".(?:..)*\z"] {
            let started = std::time::Instant::now();
            let spans = small_page_spans(&text, 1024, pattern);
            let elapsed = started.elapsed();
            assert_eq!(
                spans.last().map(|s| s.1),
                Some(text.len() as u64),
                "{pattern}"
            );
            assert!(
                elapsed < std::time::Duration::from_secs(10),
                "{pattern} took {elapsed:?}"
            );
        }
    }

    struct FaultyPagedReader {
        fp: FileFingerprint,
        mode: FaultMode,
    }

    enum FaultMode {
        EarlyEof,
        OverRead,
    }

    impl PagedReader for FaultyPagedReader {
        fn fingerprint(&self) -> Result<FileFingerprint, PagedError> {
            Ok(self.fp)
        }

        fn read_at(&self, _offset: u64, buf: &mut [u8]) -> Result<usize, PagedError> {
            match self.mode {
                FaultMode::EarlyEof => Ok(0),
                FaultMode::OverRead => Ok(buf.len().saturating_add(1)),
            }
        }
    }

    #[test]
    fn paged_buffer_clamps_cache_and_fails_closed_on_faulty_reader() {
        let reader = MemoryPagedReader::new(vec![b'x'; 64], 1, 1, 1);
        let pager = match PagedBuffer::open(reader, usize::MAX) {
            Ok(p) => p,
            Err(err) => panic!("open failed: {err}"),
        };
        assert_eq!(pager.max_cache_bytes(), MAX_PAGER_CACHE_BYTES);

        let fp = FileFingerprint {
            dev: 1,
            ino: 2,
            size: 128,
            mtime_ns: 1,
        };
        let mut eof_pager = match PagedBuffer::open(
            FaultyPagedReader {
                fp,
                mode: FaultMode::EarlyEof,
            },
            PAGER_PAGE_BYTES,
        ) {
            Ok(p) => p,
            Err(err) => panic!("open eof failed: {err}"),
        };
        assert!(matches!(
            eof_pager.read_bytes(0, 64),
            Err(PagedError::Io(_))
        ));

        let mut over_pager = match PagedBuffer::open(
            FaultyPagedReader {
                fp,
                mode: FaultMode::OverRead,
            },
            PAGER_PAGE_BYTES,
        ) {
            Ok(p) => p,
            Err(err) => panic!("open over-read failed: {err}"),
        };
        assert!(matches!(
            over_pager.read_bytes(0, 64),
            Err(PagedError::Io(_))
        ));
    }

    struct PatternPagedReader {
        fp: FileFingerprint,
    }

    impl PagedReader for PatternPagedReader {
        fn fingerprint(&self) -> Result<FileFingerprint, PagedError> {
            Ok(self.fp)
        }

        fn read_at(&self, _offset: u64, buf: &mut [u8]) -> Result<usize, PagedError> {
            buf.fill(b'a');
            Ok(buf.len())
        }
    }

    #[test]
    fn paged_read_bytes_caps_at_max_paged_read_bytes() {
        let fp = FileFingerprint {
            dev: 1,
            ino: 9,
            size: (MAX_PAGED_READ_BYTES as u64).saturating_add(4096),
            mtime_ns: 1,
        };
        let mut pager = match PagedBuffer::open(PatternPagedReader { fp }, PAGER_PAGE_BYTES * 2) {
            Ok(p) => p,
            Err(err) => panic!("open failed: {err}"),
        };
        let out = match pager.read_bytes(0, MAX_PAGED_READ_BYTES + 1024) {
            Ok(b) => b,
            Err(err) => panic!("read failed: {err}"),
        };
        assert_eq!(out.len(), MAX_PAGED_READ_BYTES);
    }
}
