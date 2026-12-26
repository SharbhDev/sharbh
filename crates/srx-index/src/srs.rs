//! Pure-integer `SM-2` spaced-repetition scheduler for `#card` blocks (`FF-234`).
//!
//! Stores review state strictly inside `graph_srs_cards` scoped by `vault_id` (`0x0819..=0x081A`).
//! Zero `std::fs` calls and zero floating-point rounding drift.

use crate::graph::next_graph_rev;
use crate::store::SqliteSearchIndex;
use crate::types::IndexError;
use rusqlite::{OptionalExtension, params};
use srx_proto::{SrsCardEntry, SrsDueListResp, SrsRating, SrsRecordReviewResp};

/// Default ease factor in basis points (`2.50x`).
pub const SRS_EASE_DEFAULT_BP: u16 = 2_500;
/// Minimum clamped ease factor in basis points (`1.30x`).
pub const SRS_EASE_MIN_BP: u16 = 1_300;
/// Maximum clamped ease factor in basis points (`3.50x`).
pub const SRS_EASE_MAX_BP: u16 = 3_500;
/// Maximum interval in whole days (`100` years).
pub const SRS_MAX_INTERVAL_DAYS: u32 = 36_500;
/// Hard ceiling on cards returned by one `srs_due_list` call.
pub const SRS_MAX_DUE_LIST: u32 = 100;

const SECONDS_PER_DAY: i64 = 86_400;
const AGAIN_RETRY_SECS: i64 = 600;

/// Next scheduled `SM-2` state emitted by [`sm2_transition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sm2Next {
    pub ease_bp: u16,
    pub interval_days: u32,
    pub repetitions: u32,
    pub lapses: u32,
    pub due_epoch_s: i64,
}

fn storage_err(err: rusqlite::Error) -> IndexError {
    IndexError::Storage {
        detail: err.to_string(),
    }
}

fn rating_to_str(rating: SrsRating) -> &'static str {
    match rating {
        SrsRating::Again => "again",
        SrsRating::Hard => "hard",
        SrsRating::Good => "good",
        SrsRating::Easy => "easy",
    }
}

fn parse_rating(raw: Option<String>) -> Option<SrsRating> {
    match raw.as_deref() {
        Some("again") => Some(SrsRating::Again),
        Some("hard") => Some(SrsRating::Hard),
        Some("good") => Some(SrsRating::Good),
        Some("easy") => Some(SrsRating::Easy),
        _ => None,
    }
}

fn clamp_days(days: u64) -> u32 {
    u32::try_from(days.clamp(1, u64::from(SRS_MAX_INTERVAL_DAYS))).unwrap_or(SRS_MAX_INTERVAL_DAYS)
}

/// Computes the next deterministic integer `SM-2` card state.
pub fn sm2_transition(
    ease_bp: u16,
    interval_days: u32,
    repetitions: u32,
    lapses: u32,
    rating: SrsRating,
    now_epoch_s: i64,
) -> Sm2Next {
    let base_ease = ease_bp.clamp(SRS_EASE_MIN_BP, SRS_EASE_MAX_BP);
    match rating {
        SrsRating::Again => Sm2Next {
            ease_bp: base_ease
                .saturating_sub(200)
                .clamp(SRS_EASE_MIN_BP, SRS_EASE_MAX_BP),
            interval_days: 0,
            repetitions: 0,
            lapses: lapses.saturating_add(1),
            due_epoch_s: now_epoch_s.saturating_add(AGAIN_RETRY_SECS),
        },
        SrsRating::Hard => {
            let next_ease = base_ease
                .saturating_sub(150)
                .clamp(SRS_EASE_MIN_BP, SRS_EASE_MAX_BP);
            let next_days = if repetitions == 0 {
                1
            } else {
                clamp_days((u64::from(interval_days.max(1)).saturating_mul(12)) / 10)
            };
            Sm2Next {
                ease_bp: next_ease,
                interval_days: next_days,
                repetitions: repetitions.saturating_add(1),
                lapses,
                due_epoch_s: now_epoch_s
                    .saturating_add(i64::from(next_days).saturating_mul(SECONDS_PER_DAY)),
            }
        }
        SrsRating::Good => {
            let next_days = match repetitions {
                0 => 1,
                1 => 6,
                _ => clamp_days(
                    (u64::from(interval_days.max(1)).saturating_mul(u64::from(base_ease))) / 1_000,
                ),
            };
            Sm2Next {
                ease_bp: base_ease,
                interval_days: next_days,
                repetitions: repetitions.saturating_add(1),
                lapses,
                due_epoch_s: now_epoch_s
                    .saturating_add(i64::from(next_days).saturating_mul(SECONDS_PER_DAY)),
            }
        }
        SrsRating::Easy => {
            let next_ease = base_ease
                .saturating_add(150)
                .clamp(SRS_EASE_MIN_BP, SRS_EASE_MAX_BP);
            let next_days = match repetitions {
                0 => 4,
                1 => 8,
                _ => clamp_days(
                    (u64::from(interval_days.max(1))
                        .saturating_mul(u64::from(next_ease))
                        .saturating_mul(13))
                        / 10_000,
                ),
            };
            Sm2Next {
                ease_bp: next_ease,
                interval_days: next_days,
                repetitions: repetitions.saturating_add(1),
                lapses,
                due_epoch_s: now_epoch_s
                    .saturating_add(i64::from(next_days).saturating_mul(SECONDS_PER_DAY)),
            }
        }
    }
}

/// Synchronizes `graph_srs_cards` for all `#card`-tagged blocks in `vault_id`.
///
/// Preserves existing review history for retained cards and removes rows whose `#card` tag was
/// removed. Returns the count of newly inserted cards.
pub fn sync_srs_cards_for_vault(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    now_epoch_s: i64,
) -> Result<u64, IndexError> {
    let conn = idx.lock_conn()?;
    conn.execute(
        "DELETE FROM graph_srs_cards
         WHERE vault_id = ?1
           AND NOT EXISTS (
               SELECT 1
               FROM graph_links l
               WHERE l.vault_id = graph_srs_cards.vault_id
                 AND l.src_block_id = graph_srs_cards.block_id
                 AND l.dst_kind = 'tag'
                 AND lower(l.dst_key) = 'card'
           )",
        params![&vault_id[..]],
    )
    .map_err(storage_err)?;

    let inserted = conn
        .execute(
            "INSERT OR IGNORE INTO graph_srs_cards
                (vault_id, block_id, ease_bp, interval_days, repetitions, lapses, due_epoch_s, last_rating)
             SELECT DISTINCT
                b.vault_id, b.block_id, ?2, 0, 0, 0, ?3, NULL
             FROM graph_blocks b
             INNER JOIN graph_links l
                ON l.vault_id = b.vault_id
               AND l.src_block_id = b.block_id
             WHERE b.vault_id = ?1
               AND l.dst_kind = 'tag'
               AND lower(l.dst_key) = 'card'",
            params![&vault_id[..], i64::from(SRS_EASE_DEFAULT_BP), now_epoch_s],
        )
        .map_err(storage_err)?;

    Ok(u64::try_from(inserted).unwrap_or(0))
}

/// Returns due `#card` entries for `vault_id` at `now_epoch_s` (`0x0819`).
pub fn srs_due_list(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    now_epoch_s: i64,
    limit: u32,
) -> Result<SrsDueListResp, IndexError> {
    let _ = sync_srs_cards_for_vault(idx, vault_id, now_epoch_s)?;
    let rev = next_graph_rev(idx, vault_id)?;
    let page_cap = limit.clamp(1, SRS_MAX_DUE_LIST);
    let fetch_cap = i64::from(page_cap).saturating_add(1);

    let conn = idx.lock_conn()?;
    let due_total: i64 = conn
        .query_row(
            "SELECT COUNT(*)
             FROM graph_srs_cards
             WHERE vault_id = ?1
               AND due_epoch_s <= ?2",
            params![&vault_id[..], now_epoch_s],
            |row| row.get(0),
        )
        .map_err(storage_err)?;

    let mut stmt = conn
        .prepare(
            "SELECT
                c.block_id,
                p.slug,
                p.rel_path,
                b.ord,
                b.body_redacted,
                c.ease_bp,
                c.interval_days,
                c.repetitions,
                c.lapses,
                c.due_epoch_s,
                c.last_rating
             FROM graph_srs_cards c
             INNER JOIN graph_blocks b
                ON b.vault_id = c.vault_id
               AND b.block_id = c.block_id
             INNER JOIN graph_pages p
                ON p.vault_id = b.vault_id
               AND p.page_id = b.page_id
             WHERE c.vault_id = ?1
               AND c.due_epoch_s <= ?2
             ORDER BY c.due_epoch_s ASC, c.block_id ASC
             LIMIT ?3",
        )
        .map_err(storage_err)?;

    let rows = stmt
        .query_map(params![&vault_id[..], now_epoch_s, fetch_cap], |r| {
            let ease_raw: i64 = r.get(5)?;
            let interval_raw: i64 = r.get(6)?;
            let reps_raw: i64 = r.get(7)?;
            let lapses_raw: i64 = r.get(8)?;
            let ord_raw: i64 = r.get(3)?;
            Ok(SrsCardEntry {
                block_id: r.get(0)?,
                slug: r.get(1)?,
                rel_path: r.get(2)?,
                ord: u32::try_from(ord_raw.max(0)).unwrap_or(0),
                prompt_redacted: r.get(4)?,
                ease_bp: u16::try_from(
                    ease_raw.clamp(i64::from(SRS_EASE_MIN_BP), i64::from(SRS_EASE_MAX_BP)),
                )
                .unwrap_or(SRS_EASE_DEFAULT_BP),
                interval_days: u32::try_from(
                    interval_raw.clamp(0, i64::from(SRS_MAX_INTERVAL_DAYS)),
                )
                .unwrap_or(0),
                repetitions: u32::try_from(reps_raw.max(0)).unwrap_or(0),
                lapses: u32::try_from(lapses_raw.max(0)).unwrap_or(0),
                due_epoch_s: r.get(9)?,
                last_rating: parse_rating(r.get(10)?),
            })
        })
        .map_err(storage_err)?;

    let mut cards = Vec::new();
    for item in rows {
        cards.push(item.map_err(storage_err)?);
    }

    let cap_usize = usize::try_from(page_cap).unwrap_or(SRS_MAX_DUE_LIST as usize);
    let has_more = cards.len() > cap_usize;
    if has_more {
        cards.truncate(cap_usize);
    }
    let next_cursor = if has_more {
        cards
            .last()
            .map(|c| format!("{}:{}", c.due_epoch_s, c.block_id))
    } else {
        None
    };

    Ok(SrsDueListResp {
        graph_rev: rev,
        due_total: u64::try_from(due_total.max(0)).unwrap_or(0),
        cards,
        next_cursor,
        has_more,
        cas_overflow_digest: None,
    })
}

/// Applies one `SM-2` review rating to `block_id` inside `vault_id` (`0x081A`).
pub fn srs_record_review(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    block_id: i64,
    rating: SrsRating,
    now_epoch_s: i64,
) -> Result<SrsRecordReviewResp, IndexError> {
    let _ = sync_srs_cards_for_vault(idx, vault_id, now_epoch_s)?;
    let rev = next_graph_rev(idx, vault_id)?;

    let conn = idx.lock_conn()?;
    let existing = conn
        .query_row(
            "SELECT
                p.slug,
                p.rel_path,
                b.ord,
                b.body_redacted,
                c.ease_bp,
                c.interval_days,
                c.repetitions,
                c.lapses
             FROM graph_srs_cards c
             INNER JOIN graph_blocks b
                ON b.vault_id = c.vault_id
               AND b.block_id = c.block_id
             INNER JOIN graph_pages p
                ON p.vault_id = b.vault_id
               AND p.page_id = b.page_id
             WHERE c.vault_id = ?1
               AND c.block_id = ?2",
            params![&vault_id[..], block_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                ))
            },
        )
        .optional()
        .map_err(storage_err)?;

    let Some((
        slug,
        rel_path,
        ord_raw,
        prompt_redacted,
        ease_raw,
        interval_raw,
        reps_raw,
        lapses_raw,
    )) = existing
    else {
        return Err(IndexError::InvalidInput(format!(
            "SRS card not found for block_id={block_id} in vault"
        )));
    };

    let current_ease =
        u16::try_from(ease_raw.clamp(i64::from(SRS_EASE_MIN_BP), i64::from(SRS_EASE_MAX_BP)))
            .unwrap_or(SRS_EASE_DEFAULT_BP);
    let current_interval =
        u32::try_from(interval_raw.clamp(0, i64::from(SRS_MAX_INTERVAL_DAYS))).unwrap_or(0);
    let current_reps = u32::try_from(reps_raw.max(0)).unwrap_or(0);
    let current_lapses = u32::try_from(lapses_raw.max(0)).unwrap_or(0);

    let next = sm2_transition(
        current_ease,
        current_interval,
        current_reps,
        current_lapses,
        rating,
        now_epoch_s,
    );

    conn.execute(
        "UPDATE graph_srs_cards
         SET ease_bp = ?3,
             interval_days = ?4,
             repetitions = ?5,
             lapses = ?6,
             due_epoch_s = ?7,
             last_rating = ?8
         WHERE vault_id = ?1
           AND block_id = ?2",
        params![
            &vault_id[..],
            block_id,
            i64::from(next.ease_bp),
            i64::from(next.interval_days),
            i64::from(next.repetitions),
            i64::from(next.lapses),
            next.due_epoch_s,
            rating_to_str(rating),
        ],
    )
    .map_err(storage_err)?;

    Ok(SrsRecordReviewResp {
        graph_rev: rev,
        card: SrsCardEntry {
            block_id,
            slug,
            rel_path,
            ord: u32::try_from(ord_raw.max(0)).unwrap_or(0),
            prompt_redacted,
            ease_bp: next.ease_bp,
            interval_days: next.interval_days,
            repetitions: next.repetitions,
            lapses: next.lapses,
            due_epoch_s: next.due_epoch_s,
            last_rating: Some(rating),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::index_vault_text;
    use srx_onnx::OfflineEmbedder;
    use srx_proto::TrustRank;
    use std::sync::Arc;

    #[test]
    fn sm2_transition_covers_all_ratings_and_clamps_bounds() {
        let now = 1_700_000_000i64;

        let again = sm2_transition(1_350, 12, 4, 1, SrsRating::Again, now);
        assert_eq!(again.ease_bp, SRS_EASE_MIN_BP);
        assert_eq!(again.interval_days, 0);
        assert_eq!(again.repetitions, 0);
        assert_eq!(again.lapses, 2);
        assert_eq!(again.due_epoch_s, now + AGAIN_RETRY_SECS);

        let hard_first = sm2_transition(SRS_EASE_DEFAULT_BP, 0, 0, 0, SrsRating::Hard, now);
        assert_eq!(hard_first.ease_bp, 2_350);
        assert_eq!(hard_first.interval_days, 1);
        assert_eq!(hard_first.repetitions, 1);

        let good_first = sm2_transition(SRS_EASE_DEFAULT_BP, 0, 0, 0, SrsRating::Good, now);
        assert_eq!(good_first.interval_days, 1);
        assert_eq!(good_first.repetitions, 1);
        let good_second = sm2_transition(
            good_first.ease_bp,
            good_first.interval_days,
            good_first.repetitions,
            0,
            SrsRating::Good,
            now,
        );
        assert_eq!(good_second.interval_days, 6);
        assert_eq!(good_second.repetitions, 2);
        let good_third = sm2_transition(
            good_second.ease_bp,
            good_second.interval_days,
            good_second.repetitions,
            0,
            SrsRating::Good,
            now,
        );
        assert_eq!(good_third.interval_days, 15);

        let easy_cap = sm2_transition(3_450, 35_000, 10, 0, SrsRating::Easy, now);
        assert_eq!(easy_cap.ease_bp, SRS_EASE_MAX_BP);
        assert_eq!(easy_cap.interval_days, SRS_MAX_INTERVAL_DAYS);
        assert_eq!(
            easy_cap.due_epoch_s,
            now + i64::from(SRS_MAX_INTERVAL_DAYS) * SECONDS_PER_DAY
        );
    }

    #[test]
    fn srs_due_list_and_review_enforce_vault_isolation() {
        let idx = SqliteSearchIndex::open_in_memory(Arc::new(OfflineEmbedder::unavailable()))
            .unwrap_or_else(|e| panic!("open index: {e}"));
        let vault_a = [0xAAu8; 32];
        let vault_b = [0xBBu8; 32];
        let now = 1_766_000_000i64;

        let doc = "- What is SM-2? #card\n- Plain note without card tag\n";
        let digest = *blake3::hash(doc.as_bytes()).as_bytes();
        index_vault_text(
            &idx,
            &vault_a,
            "pages/Flashcards.md",
            true,
            doc,
            1,
            digest,
            TrustRank::RepoUnverified,
        )
        .unwrap_or_else(|e| panic!("index vault_a: {e}"));
        index_vault_text(
            &idx,
            &vault_b,
            "pages/Other.md",
            true,
            doc,
            1,
            digest,
            TrustRank::RepoUnverified,
        )
        .unwrap_or_else(|e| panic!("index vault_b: {e}"));

        let due_a = srs_due_list(&idx, &vault_a, now, 10).unwrap_or_else(|e| panic!("due_a: {e}"));
        assert_eq!(due_a.due_total, 1);
        assert_eq!(due_a.cards.len(), 1);
        let card_a_id = due_a.cards[0].block_id;

        // Cross-vault review attempt must fail.
        let cross_err = srs_record_review(&idx, &vault_b, card_a_id, SrsRating::Good, now);
        assert!(cross_err.is_err());

        // Valid review advances due timestamp so it leaves immediate due queue.
        let reviewed = srs_record_review(&idx, &vault_a, card_a_id, SrsRating::Good, now)
            .unwrap_or_else(|e| panic!("review_a: {e}"));
        assert_eq!(reviewed.card.repetitions, 1);
        assert_eq!(reviewed.card.interval_days, 1);
        assert_eq!(reviewed.card.last_rating, Some(SrsRating::Good));

        let due_after =
            srs_due_list(&idx, &vault_a, now, 10).unwrap_or_else(|e| panic!("due_after: {e}"));
        assert_eq!(due_after.due_total, 0);

        // Vault B's card remains independently due.
        let due_b = srs_due_list(&idx, &vault_b, now, 10).unwrap_or_else(|e| panic!("due_b: {e}"));
        assert_eq!(due_b.due_total, 1);
    }
}
