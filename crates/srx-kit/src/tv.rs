//! Zero-`taffy` TV kiosk tile grid, overscan safe area, OLED shift, and D-pad reachability (`VER-SURF-15, 49, 50`).

use crate::SurfaceError;
use crate::secret_compat::{LinearSecretMatcher, SecretMatcher};
use srx_proto::StepUpChallenge;
use std::collections::{BTreeMap, BTreeSet};

/// Mandatory overscan safe-area inset percentage on TV wallboards (`INV-SURF-11`).
pub const TV_OVERSCAN_PERCENT: u32 = 5;

/// Upper bound on TV overscan inset percentage to prevent viewport collapse.
pub const TV_MAX_OVERSCAN_PERCENT: u8 = 25;

/// Disconnect threshold before TV wallboards escalate to `MutedAsh STALE` (`VER-SURF-49`).
pub const TV_STALE_THRESHOLD_SECS: u64 = 60;

/// Maximum TV enrollment QR expiry duration in seconds (`24 hours`).
pub const TV_MAX_ENROLLMENT_EXPIRES_SECS: u64 = 86_400;

const MAX_TV_TITLE_BYTES: usize = 256;
const MAX_TV_BADGE_BYTES: usize = 64;
const MAX_TV_FINGERPRINT_BYTES: usize = 128;

/// Cardinal D-pad direction for TV kiosk navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DpadDir {
    Up,
    Down,
    Left,
    Right,
}

/// Safe viewport rectangle inset by `5%` overscan on all four edges (`INV-SURF-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafeViewportRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Computes the `5%` overscan safe rectangle for a given pixel resolution.
pub fn overscan_safe_rect(screen_w: u32, screen_h: u32) -> SafeViewportRect {
    let inset_x = ((u64::from(screen_w) * u64::from(TV_OVERSCAN_PERCENT)) / 100) as u32;
    let inset_y = ((u64::from(screen_h) * u64::from(TV_OVERSCAN_PERCENT)) / 100) as u32;
    SafeViewportRect {
        x: inset_x,
        y: inset_y,
        width: screen_w.saturating_sub(inset_x.saturating_mul(2)),
        height: screen_h.saturating_sub(inset_y.saturating_mul(2)),
    }
}

/// One logical tile slot inside [`NormalizedTileGrid`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileSlot {
    pub id: u64,
    pub row: u8,
    pub col: u8,
    pub row_span: u8,
    pub col_span: u8,
}

/// Cardinal neighbors reachable from one TV tile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TvTileNeighbors {
    pub up: Option<u64>,
    pub down: Option<u64>,
    pub left: Option<u64>,
    pub right: Option<u64>,
}

/// Returns the canonical 2x2 ten-foot wallboard tile grid shared by `srx-ui --kiosk-tv`
/// and `srx-web?mode=tv` (`FF-080`).
pub fn canonical_wallboard_grid() -> NormalizedTileGrid {
    NormalizedTileGrid {
        cols: 2,
        rows: 2,
        tiles: vec![
            TileSlot {
                id: 1,
                row: 0,
                col: 0,
                row_span: 1,
                col_span: 1,
            },
            TileSlot {
                id: 2,
                row: 0,
                col: 1,
                row_span: 1,
                col_span: 1,
            },
            TileSlot {
                id: 3,
                row: 1,
                col: 0,
                row_span: 1,
                col_span: 1,
            },
            TileSlot {
                id: 4,
                row: 1,
                col: 1,
                row_span: 1,
                col_span: 1,
            },
        ],
    }
}

/// Shared 10-foot TV directional focus profile used across desktop kiosk and web wallboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TvFocusProfile {
    pub grid: NormalizedTileGrid,
    pub active_tile: u64,
    pub row_memory: BTreeMap<u8, u64>,
    pub screen_w: u32,
    pub screen_h: u32,
    pub minute_tick: u64,
}

impl TvFocusProfile {
    /// Builds the default `1920x1080` canonical 2x2 wallboard profile focused on tile `1`.
    pub fn wallboard_1080p() -> Self {
        Self::new(canonical_wallboard_grid(), 1, 1920, 1080)
    }

    /// Creates a TV focus profile, falling back to the first tile if `initial_tile` is absent.
    pub fn new(grid: NormalizedTileGrid, initial_tile: u64, screen_w: u32, screen_h: u32) -> Self {
        let active_tile = if grid.tiles.iter().any(|t| t.id == initial_tile) {
            initial_tile
        } else {
            grid.tiles.first().map(|t| t.id).unwrap_or(initial_tile)
        };
        let mut profile = Self {
            grid,
            active_tile,
            row_memory: BTreeMap::new(),
            screen_w,
            screen_h,
            minute_tick: 0,
        };
        profile.record_active_row();
        profile
    }

    fn record_active_row(&mut self) {
        if let Some(slot) = self.grid.tiles.iter().find(|t| t.id == self.active_tile) {
            self.row_memory.insert(slot.row, slot.id);
        }
    }

    /// Parses a case-insensitive cardinal D-pad direction (`up`, `down`, `left`, `right`).
    pub fn parse_dpad_dir(raw: &str) -> Option<DpadDir> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "up" => Some(DpadDir::Up),
            "down" => Some(DpadDir::Down),
            "left" => Some(DpadDir::Left),
            "right" => Some(DpadDir::Right),
            _ => None,
        }
    }

    /// Moves focus directly to `tile_id` when it exists in `self.grid`.
    pub fn focus_tile(&mut self, tile_id: u64) -> bool {
        if self.grid.tiles.iter().any(|t| t.id == tile_id) {
            self.active_tile = tile_id;
            self.record_active_row();
            true
        } else {
            false
        }
    }

    /// Moves focus one step in cardinal direction `dir` and returns the new active tile ID.
    pub fn step(&mut self, dir: DpadDir) -> Option<u64> {
        let next = self.grid.navigate(self.active_tile, dir)?;
        self.active_tile = next;
        self.record_active_row();
        Some(next)
    }

    /// Returns the row index of the currently focused tile.
    pub fn active_row(&self) -> Option<u8> {
        self.grid
            .tiles
            .iter()
            .find(|t| t.id == self.active_tile)
            .map(|t| t.row)
    }

    /// Returns the remembered tile on `row`, or its leftmost tile when unset or stale.
    pub fn last_focused_in_row(&self, row: u8) -> Option<u64> {
        if let Some(&tile_id) = self.row_memory.get(&row)
            && self
                .grid
                .tiles
                .iter()
                .any(|t| t.id == tile_id && t.row == row)
        {
            return Some(tile_id);
        }
        self.grid
            .tiles
            .iter()
            .filter(|t| t.row == row)
            .min_by_key(|t| (t.col, t.id))
            .map(|t| t.id)
    }

    /// Focuses the remembered tile on `row`, falling back to its leftmost tile.
    pub fn focus_row(&mut self, row: u8) -> Option<u64> {
        let target = self.last_focused_in_row(row)?;
        self.active_tile = target;
        self.record_active_row();
        Some(target)
    }

    /// Steps across tiles while restoring the last focused tile when moving vertically between rails.
    pub fn step_rail(&mut self, dir: DpadDir) -> Option<u64> {
        match dir {
            DpadDir::Left | DpadDir::Right => self.step(dir),
            DpadDir::Up | DpadDir::Down => {
                let spatial = self.grid.navigate(self.active_tile, dir)?;
                let target_row = self
                    .grid
                    .tiles
                    .iter()
                    .find(|t| t.id == spatial)
                    .map(|t| t.row)?;
                let target = match self.row_memory.get(&target_row).copied() {
                    Some(remembered)
                        if self
                            .grid
                            .tiles
                            .iter()
                            .any(|t| t.id == remembered && t.row == target_row) =>
                    {
                        remembered
                    }
                    _ => spatial,
                };
                self.active_tile = target;
                self.record_active_row();
                Some(target)
            }
        }
    }

    /// Clears saved focus memory for inactive rows while preserving the active row entry.
    pub fn clear_row_memory(&mut self) {
        self.row_memory.clear();
        self.record_active_row();
    }

    /// Returns all four cardinal neighbors reachable from `tile_id`.
    pub fn neighbors(&self, tile_id: u64) -> TvTileNeighbors {
        TvTileNeighbors {
            up: self.grid.navigate(tile_id, DpadDir::Up),
            down: self.grid.navigate(tile_id, DpadDir::Down),
            left: self.grid.navigate(tile_id, DpadDir::Left),
            right: self.grid.navigate(tile_id, DpadDir::Right),
        }
    }

    /// Returns the `5%` overscan safe rectangle for the current screen size.
    pub fn safe_viewport(&self) -> SafeViewportRect {
        overscan_safe_rect(self.screen_w, self.screen_h)
    }

    /// Returns the current OLED burn-in pixel shift offset (`[-4, +4] px`).
    pub const fn oled_offset(&self) -> (i8, i8) {
        NormalizedTileGrid::oled_shift_px(self.minute_tick)
    }

    /// Returns `true` when every tile is mutually reachable under D-pad traversal (Tarjan SCC).
    pub fn is_fully_navigable(&self) -> bool {
        self.grid.verify_dpad_reachability()
    }

    /// Enforces read-only TV kiosk role rules (`INV-SURF-10`).
    pub fn authorize_action(&self, is_mutation: bool) -> Result<(), SurfaceError> {
        if is_mutation {
            Err(SurfaceError::TvKioskReadOnly)
        } else {
            Ok(())
        }
    }
}

/// Zero-`taffy` logical TV grid with lowest-row/lowest-col spanning tie-break.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedTileGrid {
    pub cols: u8,
    pub rows: u8,
    pub tiles: Vec<TileSlot>,
}

impl NormalizedTileGrid {
    /// Selects the winning tile covering `(row, col)` using lowest `row`, then lowest `col`.
    pub fn tile_at(&self, row: u8, col: u8) -> Option<u64> {
        self.tiles
            .iter()
            .filter(|t| {
                row >= t.row
                    && row < t.row.saturating_add(t.row_span.max(1))
                    && col >= t.col
                    && col < t.col.saturating_add(t.col_span.max(1))
            })
            .min_by_key(|t| (t.row, t.col, t.id))
            .map(|t| t.id)
    }

    /// Computes OLED pixel-shift drift offset (`[-4, +4] px`) for burn-in protection.
    pub const fn oled_shift_px(minute_tick: u64) -> (i8, i8) {
        let phase = (minute_tick % 9) as i8 - 4;
        (phase, -phase / 2)
    }

    /// Computes monotonic spatial D-pad movement with deterministic `(row, col, id)` tie-break.
    pub fn navigate(&self, from_id: u64, dir: DpadDir) -> Option<u64> {
        let origin = self.tiles.iter().find(|t| t.id == from_id)?;
        let origin_row_end = origin.row.saturating_add(origin.row_span.max(1));
        let origin_col_end = origin.col.saturating_add(origin.col_span.max(1));

        let mut candidates: Vec<(u32, u32, u8, u8, u64)> = Vec::new();
        for other in &self.tiles {
            if other.id == from_id {
                continue;
            }
            let other_row_end = other.row.saturating_add(other.row_span.max(1));
            let other_col_end = other.col.saturating_add(other.col_span.max(1));
            let (primary, cross) = match dir {
                DpadDir::Right => {
                    if other.col < origin_col_end {
                        continue;
                    }
                    (
                        u32::from(other.col - origin_col_end),
                        span_distance(origin.row, origin_row_end, other.row, other_row_end),
                    )
                }
                DpadDir::Left => {
                    if other_col_end > origin.col {
                        continue;
                    }
                    (
                        u32::from(origin.col - other_col_end),
                        span_distance(origin.row, origin_row_end, other.row, other_row_end),
                    )
                }
                DpadDir::Down => {
                    if other.row < origin_row_end {
                        continue;
                    }
                    (
                        u32::from(other.row - origin_row_end),
                        span_distance(origin.col, origin_col_end, other.col, other_col_end),
                    )
                }
                DpadDir::Up => {
                    if other_row_end > origin.row {
                        continue;
                    }
                    (
                        u32::from(origin.row - other_row_end),
                        span_distance(origin.col, origin_col_end, other.col, other_col_end),
                    )
                }
            };
            candidates.push((primary, cross, other.row, other.col, other.id));
        }
        candidates.sort();
        candidates.first().map(|entry| entry.4)
    }

    /// Retains focus after dynamic tile updates, falling back to lowest `(row, col, id)`.
    pub fn retain_focus_after_update(&self, current: u64, new_tiles: &[TileSlot]) -> Option<u64> {
        if new_tiles.iter().any(|t| t.id == current) {
            return Some(current);
        }
        new_tiles
            .iter()
            .min_by_key(|t| (t.row, t.col, t.id))
            .map(|t| t.id)
    }

    /// Proves every tile has a unique ID, valid bounds, cell visibility, and one Tarjan SCC (`VER-SURF-50`).
    pub fn verify_dpad_reachability(&self) -> bool {
        if self.tiles.is_empty() {
            return true;
        }
        if self.cols == 0 || self.rows == 0 {
            return false;
        }
        let mut unique_ids = BTreeSet::new();
        for tile in &self.tiles {
            if tile.row_span == 0 || tile.col_span == 0 || !unique_ids.insert(tile.id) {
                return false;
            }
            let row_ok = tile
                .row
                .checked_add(tile.row_span)
                .is_some_and(|end| end <= self.rows);
            let col_ok = tile
                .col
                .checked_add(tile.col_span)
                .is_some_and(|end| end <= self.cols);
            if !row_ok || !col_ok {
                return false;
            }
        }
        let mut reachable = BTreeSet::new();
        for r in 0..self.rows {
            for c in 0..self.cols {
                if let Some(id) = self.tile_at(r, c) {
                    reachable.insert(id);
                }
            }
        }
        if !self.tiles.iter().all(|t| reachable.contains(&t.id)) {
            return false;
        }

        let id_to_idx: BTreeMap<u64, usize> = self
            .tiles
            .iter()
            .enumerate()
            .map(|(idx, t)| (t.id, idx))
            .collect();
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); self.tiles.len()];
        for (idx, tile) in self.tiles.iter().enumerate() {
            for dir in [DpadDir::Up, DpadDir::Down, DpadDir::Left, DpadDir::Right] {
                if let Some(target_id) = self.navigate(tile.id, dir)
                    && let Some(&target_idx) = id_to_idx.get(&target_id)
                {
                    adj[idx].push(target_idx);
                }
            }
        }

        tarjan_scc_count(&adj) == 1
    }
}

fn span_distance(a_start: u8, a_end: u8, b_start: u8, b_end: u8) -> u32 {
    if a_start < b_end && b_start < a_end {
        0
    } else if a_end <= b_start {
        u32::from(b_start - a_end) + 1
    } else {
        u32::from(a_start - b_end) + 1
    }
}

fn tarjan_scc_count(adj: &[Vec<usize>]) -> usize {
    let n = adj.len();
    let mut index: usize = 0;
    let mut indices: Vec<Option<usize>> = vec![None; n];
    let mut lowlink: Vec<usize> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();
    let mut sccs: usize = 0;

    for start in 0..n {
        if indices[start].is_some() {
            continue;
        }
        indices[start] = Some(index);
        lowlink[start] = index;
        index += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((v, next_edge)) = call_stack.last_mut() {
            let v_id = *v;
            if *next_edge < adj[v_id].len() {
                let w = adj[v_id][*next_edge];
                *next_edge += 1;
                if indices[w].is_none() {
                    indices[w] = Some(index);
                    lowlink[w] = index;
                    index += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w]
                    && let Some(w_idx) = indices[w]
                {
                    lowlink[v_id] = lowlink[v_id].min(w_idx);
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[v_id]);
                }
                if indices[v_id] == Some(lowlink[v_id]) {
                    sccs += 1;
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        if w == v_id {
                            break;
                        }
                    }
                }
            }
        }
    }
    sccs
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn scrub_tv_text(matcher: &LinearSecretMatcher, raw: &str, max_bytes: usize) -> String {
    let cleaned = crate::secret_compat::strip_unsafe_before_redact(raw);
    let (redacted, _) = matcher.redact(&cleaned);
    let safe: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate_utf8_bytes(&safe, max_bytes)
}

/// Read-only sanitized view rendered on public TV wallboards (`VER-SURF-50`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TvSanitizedView {
    pub title: String,
    pub status_badge: String,
    pub overscan_margin_pct: u8,
    pub stale: bool,
    pub step_up_challenge: Option<StepUpChallenge>,
}

impl TvSanitizedView {
    /// Builds a read-only TV view enforcing `>= 5%` overscan and `> 60 s` stale escalation.
    pub fn new(
        title: impl Into<String>,
        status_badge: impl Into<String>,
        overscan_margin_pct: u8,
        disconnected_secs: u64,
        step_up_challenge: Option<StepUpChallenge>,
    ) -> Self {
        let matcher = LinearSecretMatcher::new();
        let stale = disconnected_secs > TV_STALE_THRESHOLD_SECS;
        let badge = if stale {
            "STALE".to_owned()
        } else {
            scrub_tv_text(&matcher, &status_badge.into(), MAX_TV_BADGE_BYTES)
        };
        Self {
            title: scrub_tv_text(&matcher, &title.into(), MAX_TV_TITLE_BYTES),
            status_badge: badge,
            overscan_margin_pct: overscan_margin_pct.clamp(5, TV_MAX_OVERSCAN_PERCENT),
            stale,
            step_up_challenge,
        }
    }

    /// Rejects every mutation initiated from a TV remote (`INV-SURF-10`).
    pub fn authorize_mutation(&self) -> Result<(), SurfaceError> {
        Err(SurfaceError::TvKioskReadOnly)
    }
}

/// Read-only TV enrollment screen distinct from Action Step-Up QR prompts (`INV-SURF-10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TvEnrollmentView {
    pub pairing_code: String,
    pub srx_id_fingerprint: String,
    pub expires_secs: u64,
    pub banner: String,
    pub read_only_scope_label: String,
    pub is_enrollment_not_step_up: bool,
}

impl TvEnrollmentView {
    /// Builds a sanitized TV enrollment view enforcing `XXXX-XXXX` code syntax.
    pub fn new(
        pairing_code: impl Into<String>,
        srx_id_fingerprint: impl Into<String>,
        expires_secs: u64,
    ) -> Result<Self, SurfaceError> {
        if expires_secs == 0 || expires_secs > TV_MAX_ENROLLMENT_EXPIRES_SECS {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let code = pairing_code.into().trim().to_ascii_uppercase();
        let parts: Vec<&str> = code.split('-').collect();
        if parts.len() != 2
            || parts[0].len() != 4
            || parts[1].len() != 4
            || !parts[0].bytes().all(|b| b.is_ascii_alphanumeric())
            || !parts[1].bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let matcher = LinearSecretMatcher::new();
        let fingerprint = scrub_tv_text(
            &matcher,
            &srx_id_fingerprint.into(),
            MAX_TV_FINGERPRINT_BYTES,
        );
        if fingerprint.trim().is_empty() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        Ok(Self {
            pairing_code: code,
            srx_id_fingerprint: fingerprint,
            expires_secs,
            banner: "Pair TV Wallboard (Read-Only Vault 0)".to_owned(),
            read_only_scope_label: "Appearance & Wallboard only — never approves actions"
                .to_owned(),
            is_enrollment_not_step_up: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tv_view_clamps_overscan_and_bounds_text_and_enrollment() {
        let view = TvSanitizedView::new("t".repeat(512), "b".repeat(128), 99, 0, None);
        assert_eq!(view.overscan_margin_pct, TV_MAX_OVERSCAN_PERCENT);
        assert!(view.title.len() <= MAX_TV_TITLE_BYTES);
        assert!(view.status_badge.len() <= MAX_TV_BADGE_BYTES);

        assert!(TvEnrollmentView::new("ABCD-1234", "fp-1", 0).is_err());
        assert!(
            TvEnrollmentView::new("ABCD-1234", "fp-1", TV_MAX_ENROLLMENT_EXPIRES_SECS + 1).is_err()
        );
        assert!(TvEnrollmentView::new("ABCD-1234", "   ", 60).is_err());
        assert!(TvEnrollmentView::new("ABCD-1234", "fp-1", 60).is_ok());
    }

    #[test]
    fn tile_grid_rejects_zero_row_or_col_span() {
        let bad = NormalizedTileGrid {
            cols: 2,
            rows: 2,
            tiles: vec![TileSlot {
                id: 1,
                row: 0,
                col: 0,
                row_span: 0,
                col_span: 1,
            }],
        };
        assert!(!bad.verify_dpad_reachability());
    }
}
