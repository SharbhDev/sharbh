//! Pure-Rust, read-only Sharbh Marketplace catalog browse over verified Hub snapshots (`FF-174`).
//!
//! Zero outbound network sockets: reads only verified cached `StaticHubSnapshot` envelopes and
//! digest-pinned `HubDisplayShard` files under `<state_dir>/hub/`, staying `AirgapLocal`-safe.

use crate::daemon::sanitize_terminal_output;
use crate::error::WebError;
use crate::workspace::{is_bidi_override, open_regular_nofollow};
use serde::Serialize;
use srx_policy::hub::{
    HubVerifyOptions, VerifiedHubSnapshot, default_trinity_tuf_root, validate_display_shard,
    verify_static_hub_snapshot,
};
use srx_proto::{
    HUB_DEFAULT_TAP_ID, HUB_MAX_DISPLAY_SHARD_ROWS, HUB_MAX_SNAPSHOT_BYTES, HubDisplayShard,
    HubDisplayShardDigest, HubListingStatus, HubTrustTier, MarketSearchResp, TufClientState,
    TufRootMetadata,
};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Maximum UTF-8 byte length accepted for a marketplace search query.
pub const MAX_MARKET_QUERY_BYTES: usize = 256;
/// Hard maximum rows returned per marketplace query (`<= 100`, matching `HubDisplayShard`).
pub const MAX_MARKET_LIMIT: usize = HUB_MAX_DISPLAY_SHARD_ROWS;
/// Default rows returned per marketplace query when `limit` is omitted.
pub const DEFAULT_MARKET_LIMIT: usize = 50;
/// Maximum accepted cached `root.json` size (`1 MiB`).
pub const MAX_MARKET_ROOT_BYTES: usize = 1024 * 1024;
/// Maximum accepted cached display shard JSON size (`512 KiB`).
pub const MAX_MARKET_SHARD_JSON_BYTES: usize = 512 * 1024;
/// Subdirectory under `--state-dir` holding cached verified Hub files.
pub const HUB_CACHE_SUBDIR: &str = "hub";
/// Subdirectory under `<state_dir>/hub` holding per-tap cached verified Hub snapshots.
pub const HUB_TAPS_SUBDIR: &str = "taps";
/// Subdirectory under `<state_dir>/hub` holding cached display shard JSON files.
pub const HUB_SHARDS_SUBDIR: &str = "shards";

/// Validated read-only marketplace query parameters (`FF-174`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MarketQuery {
    pub query: String,
    pub class: Option<String>,
    pub facet: Option<String>,
    pub tap: String,
    pub limit: usize,
    pub include_tombstone: bool,
}

impl Default for MarketQuery {
    fn default() -> Self {
        Self {
            query: String::new(),
            class: None,
            facet: None,
            tap: HUB_DEFAULT_TAP_ID.to_owned(),
            limit: DEFAULT_MARKET_LIMIT,
            include_tombstone: false,
        }
    }
}

/// Sanitized read-only catalog row returned by `srx-web` marketplace endpoints (`FF-174`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MarketCatalogRow {
    pub coordinate: String,
    pub id: String,
    pub class: String,
    pub version: String,
    pub summary: String,
    pub license_spdx: String,
    pub trust_tier: String,
    pub status: String,
    pub byte_size: u64,
    pub sha256: String,
    pub install_command: Option<String>,
}

/// Committed display shard digest summary exposed for shard navigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MarketShardInfo {
    pub shard_id: String,
    pub facet: String,
    pub page: u32,
    pub row_count: u16,
    pub gzip_bytes: u32,
    pub sha256: String,
}

/// Read-only marketplace catalog response rendered as JSON or `0 B JS` HTML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MarketCatalogPage {
    pub tap: String,
    pub snapshot_version: u64,
    pub revocation_epoch: u64,
    pub total_matched: usize,
    pub rows: Vec<MarketCatalogRow>,
    pub shards: Vec<MarketShardInfo>,
    pub source: String,
}

const fn is_forbidden_market_invisible(c: char) -> bool {
    is_bidi_override(c)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200D}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Strips ANSI escapes, control characters, and BiDi/invisible runes from catalog strings.
pub fn sanitize_catalog_text(raw: &str) -> String {
    sanitize_terminal_output(raw)
        .chars()
        .filter(|&c| !c.is_control() && !is_forbidden_market_invisible(c))
        .collect()
}

fn has_control_or_bidi(raw: &str) -> bool {
    raw.chars()
        .any(|c| c.is_control() || is_forbidden_market_invisible(c))
}

fn is_valid_tap_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_'))
}

fn is_valid_filter_slug(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_'))
}

/// Validates a [`MarketQuery`] fail-closed before scanning verified catalog data.
pub fn validate_market_query(q: &MarketQuery) -> Result<(), WebError> {
    if q.query.len() > MAX_MARKET_QUERY_BYTES {
        return Err(WebError::BadRequest(format!(
            "Marketplace query exceeds {MAX_MARKET_QUERY_BYTES} bytes."
        )));
    }
    if has_control_or_bidi(&q.query) {
        return Err(WebError::BadRequest(
            "Marketplace query contains control or BiDi characters.".to_owned(),
        ));
    }
    if has_control_or_bidi(&q.tap) || !is_valid_tap_id(&q.tap) {
        return Err(WebError::BadRequest(
            "Marketplace tap must be 1..=64 lowercase ASCII identifier characters.".to_owned(),
        ));
    }
    if q.limit == 0 || q.limit > MAX_MARKET_LIMIT {
        return Err(WebError::BadRequest(format!(
            "Marketplace limit must be in 1..={MAX_MARKET_LIMIT}."
        )));
    }
    if let Some(cls) = q.class.as_deref()
        && (has_control_or_bidi(cls) || !is_valid_filter_slug(cls))
    {
        return Err(WebError::BadRequest(
            "Marketplace class filter must be 1..=64 lowercase ASCII slug characters.".to_owned(),
        ));
    }
    if let Some(facet) = q.facet.as_deref()
        && (has_control_or_bidi(facet) || !is_valid_filter_slug(facet))
    {
        return Err(WebError::BadRequest(
            "Marketplace facet filter must be 1..=64 lowercase ASCII slug characters.".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a display shard identifier against path traversal and unsafe characters.
pub fn validate_shard_id(raw: &str) -> Result<(), WebError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 128
        || bytes[0] == b'.'
        || raw.ends_with('.')
        || raw.contains("..")
        || raw.contains('/')
        || raw.contains('\\')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
    {
        return Err(WebError::BadRequest(
            "Invalid marketplace shard identifier.".to_owned(),
        ));
    }
    Ok(())
}

fn ensure_real_dir(path: &Path, label: &str) -> Result<(), WebError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            WebError::BadRequest(format!("Marketplace {label} not found."))
        } else {
            WebError::Forbidden(format!("Cannot stat marketplace {label}: {e}"))
        }
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(WebError::Forbidden(format!(
            "Marketplace {label} must be a real non-symlink directory."
        )));
    }
    Ok(())
}

fn read_confined_regular_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, WebError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            WebError::BadRequest(format!("Marketplace {label} not found."))
        } else {
            WebError::Forbidden(format!("Cannot stat marketplace {label}: {e}"))
        }
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(WebError::Forbidden(format!(
            "Marketplace {label} must be a regular non-symlink file."
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(WebError::PayloadTooLarge(format!(
            "Marketplace {label} exceeds {max_bytes} bytes."
        )));
    }
    let file = open_regular_nofollow(path).map_err(|e| {
        WebError::Forbidden(format!(
            "Marketplace {label} rejected by nofollow policy: {e}"
        ))
    })?;
    let mut out = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(WebError::PayloadTooLarge(format!(
            "Marketplace {label} exceeds {max_bytes} bytes."
        )));
    }
    Ok(out)
}

fn shard_infos(digests: &[HubDisplayShardDigest]) -> Vec<MarketShardInfo> {
    digests
        .iter()
        .map(|d| MarketShardInfo {
            shard_id: sanitize_catalog_text(&d.shard_id),
            facet: sanitize_catalog_text(&d.facet),
            page: d.page,
            row_count: d.row_count,
            gzip_bytes: d.gzip_bytes,
            sha256: sanitize_catalog_text(&d.sha256),
        })
        .collect()
}

fn format_trust_tier(tier: HubTrustTier) -> &'static str {
    match tier {
        HubTrustTier::SignedManifest => "signed_manifest",
        HubTrustTier::UserPinned => "user_pinned",
        HubTrustTier::Blocked => "blocked",
    }
}

fn format_listing_status(status: HubListingStatus) -> &'static str {
    match status {
        HubListingStatus::Active => "active",
        HubListingStatus::Yanked => "yanked",
        HubListingStatus::Tombstone => "tombstone",
    }
}

/// Searches manifests inside an already-verified [`VerifiedHubSnapshot`] in memory.
pub fn search_verified_snapshot(
    verified: &VerifiedHubSnapshot,
    q: &MarketQuery,
) -> Result<MarketCatalogPage, WebError> {
    validate_market_query(q)?;
    let needle = q.query.trim().to_ascii_lowercase();
    let mut ranked: Vec<(u8, String, MarketCatalogRow)> = Vec::new();

    for entry in verified.manifests.values() {
        let m = &entry.manifest;
        if let Some(cls) = q.class.as_deref()
            && !m.class.as_str().eq_ignore_ascii_case(cls)
        {
            continue;
        }
        if let Some(facet) = q.facet.as_deref()
            && !m.class.as_str().eq_ignore_ascii_case(facet)
        {
            continue;
        }
        let id_l = m.id.to_ascii_lowercase();
        let rank = if needle.is_empty() || id_l == needle {
            0
        } else if id_l.starts_with(&needle) {
            1
        } else if id_l.contains(&needle) {
            2
        } else if m.class.as_str().to_ascii_lowercase().contains(&needle)
            || m.version.to_ascii_lowercase().contains(&needle)
            || m.license_spdx.to_ascii_lowercase().contains(&needle)
        {
            3
        } else {
            continue;
        };
        let coordinate = sanitize_catalog_text(&format!("{}/{}@{}", q.tap, m.id, m.version));
        let install_command = Some(format!("srx plugin add {coordinate}"));
        ranked.push((
            rank,
            m.id.clone(),
            MarketCatalogRow {
                coordinate,
                id: sanitize_catalog_text(&m.id),
                class: sanitize_catalog_text(m.class.as_str()),
                version: sanitize_catalog_text(&m.version),
                summary: String::new(),
                license_spdx: sanitize_catalog_text(&m.license_spdx),
                trust_tier: "signed_manifest".to_owned(),
                status: "active".to_owned(),
                byte_size: m.byte_size,
                sha256: sanitize_catalog_text(&m.sha256),
                install_command,
            },
        ));
    }

    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let total_matched = ranked.len();
    let rows = ranked
        .into_iter()
        .take(q.limit)
        .map(|(_, _, row)| row)
        .collect();

    Ok(MarketCatalogPage {
        tap: sanitize_catalog_text(&q.tap),
        snapshot_version: verified.snapshot.version,
        revocation_epoch: verified.revocation.epoch,
        total_matched,
        rows,
        shards: shard_infos(&verified.snapshot.display_shards),
        source: "verified_snapshot".to_owned(),
    })
}

/// Validates and filters a decoupled paginated [`HubDisplayShard`] against optional snapshot digest.
pub fn filter_verified_display_shard(
    shard: &HubDisplayShard,
    expected_digest: Option<&HubDisplayShardDigest>,
    shard_bytes: Option<&[u8]>,
    snapshot_version: u64,
    revocation_epoch: u64,
    q: &MarketQuery,
) -> Result<MarketCatalogPage, WebError> {
    validate_market_query(q)?;
    validate_display_shard(shard, expected_digest, shard_bytes)
        .map_err(|e| WebError::Forbidden(format!("Display shard verification failed: {e}")))?;

    let needle = q.query.trim().to_ascii_lowercase();
    let mut ranked: Vec<(u8, String, MarketCatalogRow)> = Vec::new();

    for row in &shard.rows {
        if row.status == HubListingStatus::Tombstone && !q.include_tombstone {
            continue;
        }
        if let Some(cls) = q.class.as_deref()
            && !row.class.as_str().eq_ignore_ascii_case(cls)
        {
            continue;
        }
        if let Some(facet) = q.facet.as_deref()
            && !row.class.as_str().eq_ignore_ascii_case(facet)
            && !shard.facet.eq_ignore_ascii_case(facet)
        {
            continue;
        }
        let id_l = row.id.to_ascii_lowercase();
        let coord_l = row.coordinate.to_ascii_lowercase();
        let rank = if needle.is_empty() || id_l == needle {
            0
        } else if id_l.starts_with(&needle) {
            1
        } else if id_l.contains(&needle) || coord_l.contains(&needle) {
            2
        } else if row.summary.to_ascii_lowercase().contains(&needle)
            || row.class.as_str().to_ascii_lowercase().contains(&needle)
            || row.version.to_ascii_lowercase().contains(&needle)
            || row.license_spdx.to_ascii_lowercase().contains(&needle)
        {
            3
        } else {
            continue;
        };
        let install_command = row.install_command().map(|cmd| sanitize_catalog_text(&cmd));
        ranked.push((
            rank,
            row.id.clone(),
            MarketCatalogRow {
                coordinate: sanitize_catalog_text(&row.coordinate),
                id: sanitize_catalog_text(&row.id),
                class: sanitize_catalog_text(row.class.as_str()),
                version: sanitize_catalog_text(&row.version),
                summary: sanitize_catalog_text(&row.summary),
                license_spdx: sanitize_catalog_text(&row.license_spdx),
                trust_tier: format_trust_tier(row.trust_tier).to_owned(),
                status: format_listing_status(row.status).to_owned(),
                byte_size: row.byte_size,
                sha256: sanitize_catalog_text(&row.sha256),
                install_command,
            },
        ));
    }

    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let total_matched = ranked.len();
    let rows = ranked
        .into_iter()
        .take(q.limit)
        .map(|(_, _, row)| row)
        .collect();

    Ok(MarketCatalogPage {
        tap: sanitize_catalog_text(&q.tap),
        snapshot_version,
        revocation_epoch,
        total_matched,
        rows,
        shards: Vec::new(),
        source: "verified_display_shard".to_owned(),
    })
}

fn resolve_root_for_cache(cache_dir: &Path, hub_dir: &Path) -> Result<TufRootMetadata, WebError> {
    let mut candidates = Vec::with_capacity(2);
    if cache_dir != hub_dir {
        candidates.push(cache_dir.join("root.json"));
    }
    candidates.push(hub_dir.join("root.json"));

    for candidate in candidates {
        match fs::symlink_metadata(&candidate) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(WebError::Forbidden(format!(
                    "Cannot stat cached hub root.json: {e}"
                )));
            }
            Ok(_) => {
                let root_bytes =
                    read_confined_regular_bounded(&candidate, MAX_MARKET_ROOT_BYTES, "root")?;
                return serde_json::from_slice(&root_bytes).map_err(|e| {
                    WebError::Forbidden(format!("Invalid cached hub root.json: {e}"))
                });
            }
        }
    }

    default_trinity_tuf_root()
        .map_err(|e| WebError::Forbidden(format!("Invalid compiled-in Trinity TUF root: {e}")))
}

/// Loads and cryptographically verifies a cached Hub snapshot for the requested tap offline.
///
/// Resolves `<state_dir>/hub/taps/<tap>/snapshot.json` when `tap != "hub"` and present;
/// otherwise falls back to `<state_dir>/hub/snapshot.json`. Falls back to the compiled-in
/// live Trinity TUF root strictly when `root.json` is absent.
pub fn load_verified_hub_snapshot_for_tap(
    state_dir: &Path,
    tap: &str,
    now_utc_secs: i64,
) -> Result<(VerifiedHubSnapshot, PathBuf), WebError> {
    let hub_dir = state_dir.join(HUB_CACHE_SUBDIR);
    ensure_real_dir(&hub_dir, "hub cache directory")?;
    let mut cache_dir = hub_dir.clone();
    if tap != HUB_DEFAULT_TAP_ID {
        let taps_dir = hub_dir.join(HUB_TAPS_SUBDIR);
        match fs::symlink_metadata(&taps_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(WebError::Forbidden(format!(
                    "Cannot stat hub taps directory: {e}"
                )));
            }
            Ok(_) => {
                ensure_real_dir(&taps_dir, "hub taps directory")?;
                let tap_dir = taps_dir.join(tap);
                match fs::symlink_metadata(&tap_dir) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(WebError::Forbidden(format!(
                            "Cannot stat hub tap directory: {e}"
                        )));
                    }
                    Ok(_) => {
                        ensure_real_dir(&tap_dir, "hub tap directory")?;
                        let tap_snap = tap_dir.join("snapshot.json");
                        match fs::symlink_metadata(&tap_snap) {
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => {
                                return Err(WebError::Forbidden(format!(
                                    "Cannot stat hub tap snapshot: {e}"
                                )));
                            }
                            Ok(_) => cache_dir = tap_dir,
                        }
                    }
                }
            }
        }
    }
    let snap_bytes = read_confined_regular_bounded(
        &cache_dir.join("snapshot.json"),
        HUB_MAX_SNAPSHOT_BYTES,
        "snapshot",
    )?;
    let root = resolve_root_for_cache(&cache_dir, &hub_dir)?;
    let verified = verify_static_hub_snapshot(
        &snap_bytes,
        &root,
        &TufClientState::default(),
        now_utc_secs,
        HubVerifyOptions::default(),
    )
    .map_err(|e| WebError::Forbidden(format!("Hub snapshot verification failed: {e}")))?;
    Ok((verified, cache_dir))
}

/// Loads and cryptographically verifies `<state_dir>/hub/{root,snapshot}.json` offline.
pub fn load_verified_hub_snapshot_from_state_dir(
    state_dir: &Path,
    now_utc_secs: i64,
) -> Result<VerifiedHubSnapshot, WebError> {
    load_verified_hub_snapshot_for_tap(state_dir, HUB_DEFAULT_TAP_ID, now_utc_secs).map(|(v, _)| v)
}

/// Browses either the verified cached snapshot or one digest-committed display shard offline.
pub fn browse_state_dir_marketplace(
    state_dir: &Path,
    q: &MarketQuery,
    shard_id: Option<&str>,
    now_utc_secs: i64,
) -> Result<MarketCatalogPage, WebError> {
    let (verified, cache_dir) =
        load_verified_hub_snapshot_for_tap(state_dir, &q.tap, now_utc_secs)?;
    let Some(raw_id) = shard_id else {
        return search_verified_snapshot(&verified, q);
    };
    validate_shard_id(raw_id)?;
    let Some(digest) = verified
        .snapshot
        .display_shards
        .iter()
        .find(|d| d.shard_id == raw_id)
    else {
        return Err(WebError::Forbidden(
            "Display shard is not committed in verified snapshot.".to_owned(),
        ));
    };
    let shards_dir = cache_dir.join(HUB_SHARDS_SUBDIR);
    ensure_real_dir(&shards_dir, "display shards directory")?;
    let shard_path = shards_dir.join(format!("{raw_id}.json"));
    let shard_bytes =
        read_confined_regular_bounded(&shard_path, MAX_MARKET_SHARD_JSON_BYTES, "display shard")?;
    let shard: HubDisplayShard = serde_json::from_slice(&shard_bytes)
        .map_err(|e| WebError::Forbidden(format!("Invalid display shard JSON: {e}")))?;
    let mut page = filter_verified_display_shard(
        &shard,
        Some(digest),
        Some(&shard_bytes),
        verified.snapshot.version,
        verified.revocation.epoch,
        q,
    )?;
    page.shards = shard_infos(&verified.snapshot.display_shards);
    Ok(page)
}

/// Converts a sanitized `srxd` [`MarketSearchResp`] (`0x0F81`) into a [`MarketCatalogPage`].
pub fn catalog_page_from_rpc(resp: MarketSearchResp) -> MarketCatalogPage {
    MarketCatalogPage {
        tap: sanitize_catalog_text(&resp.tap),
        snapshot_version: resp.snapshot_version,
        revocation_epoch: resp.revocation_epoch,
        total_matched: usize::try_from(resp.total_matched).unwrap_or(usize::MAX),
        rows: resp
            .rows
            .into_iter()
            .map(|r| MarketCatalogRow {
                coordinate: sanitize_catalog_text(&r.coordinate),
                id: sanitize_catalog_text(&r.id),
                class: sanitize_catalog_text(&r.class),
                version: sanitize_catalog_text(&r.version),
                summary: sanitize_catalog_text(&r.summary),
                license_spdx: sanitize_catalog_text(&r.license_spdx),
                trust_tier: sanitize_catalog_text(&r.trust_tier),
                status: sanitize_catalog_text(&r.status),
                byte_size: r.byte_size,
                sha256: sanitize_catalog_text(&r.sha256),
                install_command: r.install_command.map(|c| sanitize_catalog_text(&c)),
            })
            .collect(),
        shards: resp
            .shards
            .into_iter()
            .map(|s| MarketShardInfo {
                shard_id: sanitize_catalog_text(&s.shard_id),
                facet: sanitize_catalog_text(&s.facet),
                page: s.page,
                row_count: s.row_count,
                gzip_bytes: s.gzip_bytes,
                sha256: sanitize_catalog_text(&s.sha256),
            })
            .collect(),
        source: sanitize_catalog_text(&resp.source),
    }
}

#[cfg(test)]
mod web_market_hardening_tests {
    use super::*;

    #[test]
    fn catalog_text_query_and_shard_id_block_unicode_tags_and_trailing_dots() {
        assert_eq!(sanitize_catalog_text("plug\u{200B}\u{E0041}-v1"), "plug-v1");
        let q = MarketQuery {
            query: "foo\u{E0041}".to_owned(),
            ..MarketQuery::default()
        };
        assert!(validate_market_query(&q).is_err());
        assert!(validate_shard_id("shard-1.").is_err());
        assert!(validate_shard_id("shard-1").is_ok());
    }
}
