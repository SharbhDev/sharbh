#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Read-only federated marketplace RPC handlers (`0x0F81` `MARKET_SEARCH`, `0x0F82` `MARKET_SHARD_LIST`).

use crate::DaemonError;
use srx_policy::hub::{
    HubVerifyOptions, VerifiedHubSnapshot, default_trinity_tuf_root, validate_display_shard,
    verify_static_hub_snapshot,
};
use srx_proto::{
    HUB_DEFAULT_TAP_ID, HUB_MAX_DISPLAY_SHARD_ROWS, HUB_MAX_SNAPSHOT_BYTES, HubDisplayShard,
    HubDisplayShardDigest, HubListingStatus, HubTrustTier, MarketCatalogRowDto, MarketSearchReq,
    MarketSearchResp, MarketShardInfoDto, MarketShardListResp, TufClientState, TufRootMetadata,
};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum UTF-8 byte length accepted for a marketplace search query.
pub const MAX_MARKET_QUERY_BYTES: usize = 256;
/// Default row cap returned by `MARKET_SEARCH`.
pub const DEFAULT_MARKET_LIMIT: usize = 50;
/// Hard row cap matching `HubDisplayShard` (`<= 100`).
pub const MAX_MARKET_LIMIT: usize = HUB_MAX_DISPLAY_SHARD_ROWS;
/// Maximum cached `root.json` size (`1 MiB`).
pub const MAX_MARKET_ROOT_BYTES: usize = 1024 * 1024;
/// Maximum cached display shard JSON size (`512 KiB`).
pub const MAX_MARKET_SHARD_JSON_BYTES: usize = 512 * 1024;
/// Subdirectory under `--state-dir` holding cached verified Hub files.
pub const HUB_CACHE_SUBDIR: &str = "hub";
/// Subdirectory under `<state_dir>/hub` holding per-tap cached verified Hub snapshots.
pub const HUB_TAPS_SUBDIR: &str = "taps";
/// Subdirectory under `<state_dir>/hub` holding cached display shard JSON files.
pub const HUB_SHARDS_SUBDIR: &str = "shards";

const fn is_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn has_control_or_bidi(raw: &str) -> bool {
    raw.chars()
        .any(|c| c.is_control() || is_invisible_or_bidi(c))
}

fn sanitize_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    let is_osc = chars.next() == Some(']');
                    while let Some(next) = chars.next() {
                        if is_osc && next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if !ch.is_control() && !is_invisible_or_bidi(ch) {
            out.push(ch);
        }
    }
    out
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

fn validate_shard_id(raw: &str) -> Result<(), DaemonError> {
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
        return Err(DaemonError::BadRequest(
            "invalid marketplace shard_id".to_owned(),
        ));
    }
    Ok(())
}

fn validate_search_req(req: &MarketSearchReq) -> Result<(String, usize), DaemonError> {
    if req.query.len() > MAX_MARKET_QUERY_BYTES {
        return Err(DaemonError::BadRequest(format!(
            "marketplace query exceeds {MAX_MARKET_QUERY_BYTES} bytes"
        )));
    }
    if has_control_or_bidi(&req.query) {
        return Err(DaemonError::BadRequest(
            "marketplace query contains control or BiDi characters".to_owned(),
        ));
    }
    let tap = req
        .tap
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(HUB_DEFAULT_TAP_ID);
    if has_control_or_bidi(tap) || !is_valid_tap_id(tap) {
        return Err(DaemonError::BadRequest(
            "marketplace tap must be 1..=64 lowercase ASCII identifier characters".to_owned(),
        ));
    }
    let limit = match req.limit {
        Some(n) => usize::from(n),
        None => DEFAULT_MARKET_LIMIT,
    };
    if limit == 0 || limit > MAX_MARKET_LIMIT {
        return Err(DaemonError::BadRequest(format!(
            "marketplace limit must be in 1..={MAX_MARKET_LIMIT}"
        )));
    }
    if let Some(cls) = req.class.as_deref()
        && (has_control_or_bidi(cls) || !is_valid_filter_slug(cls))
    {
        return Err(DaemonError::BadRequest(
            "marketplace class filter must be 1..=64 lowercase ASCII slug characters".to_owned(),
        ));
    }
    if let Some(facet) = req.facet.as_deref()
        && (has_control_or_bidi(facet) || !is_valid_filter_slug(facet))
    {
        return Err(DaemonError::BadRequest(
            "marketplace facet filter must be 1..=64 lowercase ASCII slug characters".to_owned(),
        ));
    }
    if let Some(shard_id) = req.shard_id.as_deref()
        && !shard_id.is_empty()
    {
        validate_shard_id(shard_id)?;
    }
    Ok((tap.to_owned(), limit))
}

fn ensure_real_dir(path: &Path, label: &str) -> Result<(), DaemonError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| DaemonError::BadRequest(format!("marketplace {label} unavailable: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(DaemonError::Policy(format!(
            "marketplace {label} must be a real non-symlink directory"
        )));
    }
    Ok(())
}

fn read_confined_regular_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, DaemonError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| DaemonError::BadRequest(format!("marketplace {label} unavailable: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DaemonError::Policy(format!(
            "marketplace {label} must be a regular non-symlink file"
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(DaemonError::BadRequest(format!(
            "marketplace {label} exceeds {max_bytes} bytes"
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc_o_nofollow() | libc_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| DaemonError::Policy(format!("open marketplace {label} failed: {e}")))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| DaemonError::Io(format!("stat marketplace {label} failed: {e}")))?;
    if !opened_meta.file_type().is_file() {
        return Err(DaemonError::Policy(format!(
            "marketplace {label} must be a regular non-symlink file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(DaemonError::Policy(format!(
                "marketplace {label} changed between stat and open"
            )));
        }
    }
    let mut out = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| DaemonError::Io(format!("read marketplace {label} failed: {e}")))?;
    if out.len() > max_bytes {
        return Err(DaemonError::BadRequest(format!(
            "marketplace {label} exceeds {max_bytes} bytes"
        )));
    }
    Ok(out)
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const fn libc_o_nofollow() -> i32 {
    0x0100
}

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const fn libc_o_nofollow() -> i32 {
    0o100000
}

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const fn libc_o_nofollow() -> i32 {
    0o400000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const fn libc_o_nofollow() -> i32 {
    0
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const fn libc_o_nonblock() -> i32 {
    0x0004
}

#[cfg(target_os = "linux")]
const fn libc_o_nonblock() -> i32 {
    0o4000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const fn libc_o_nonblock() -> i32 {
    0
}

fn server_now_utc_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
    .unwrap_or(0)
}

fn shard_infos(digests: &[HubDisplayShardDigest]) -> Vec<MarketShardInfoDto> {
    digests
        .iter()
        .map(|d| MarketShardInfoDto {
            shard_id: sanitize_text(&d.shard_id),
            facet: sanitize_text(&d.facet),
            page: d.page,
            row_count: d.row_count,
            gzip_bytes: d.gzip_bytes,
            sha256: sanitize_text(&d.sha256),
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

fn resolve_root_for_cache(
    cache_dir: &Path,
    hub_dir: &Path,
) -> Result<TufRootMetadata, DaemonError> {
    let mut candidates = Vec::with_capacity(2);
    if cache_dir != hub_dir {
        candidates.push(cache_dir.join("root.json"));
    }
    candidates.push(hub_dir.join("root.json"));

    for candidate in candidates {
        match fs::symlink_metadata(&candidate) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(DaemonError::Policy(format!(
                    "cannot stat cached hub root.json: {e}"
                )));
            }
            Ok(_) => {
                let root_bytes =
                    read_confined_regular_bounded(&candidate, MAX_MARKET_ROOT_BYTES, "root")?;
                return serde_json::from_slice(&root_bytes).map_err(|e| {
                    DaemonError::Policy(format!("invalid cached hub root.json: {e}"))
                });
            }
        }
    }

    default_trinity_tuf_root()
        .map_err(|e| DaemonError::Policy(format!("invalid compiled-in Trinity TUF root: {e}")))
}

fn load_verified_snapshot_for_tap(
    state_dir: &Path,
    tap: &str,
) -> Result<(VerifiedHubSnapshot, PathBuf), DaemonError> {
    let hub_dir = state_dir.join(HUB_CACHE_SUBDIR);
    ensure_real_dir(&hub_dir, "hub cache directory")?;
    let mut cache_dir = hub_dir.clone();
    if tap != HUB_DEFAULT_TAP_ID {
        let taps_dir = hub_dir.join(HUB_TAPS_SUBDIR);
        match fs::symlink_metadata(&taps_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(DaemonError::Policy(format!(
                    "cannot stat hub taps directory: {e}"
                )));
            }
            Ok(_) => {
                ensure_real_dir(&taps_dir, "hub taps directory")?;
                let tap_dir = taps_dir.join(tap);
                match fs::symlink_metadata(&tap_dir) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(DaemonError::Policy(format!(
                            "cannot stat hub tap directory: {e}"
                        )));
                    }
                    Ok(_) => {
                        ensure_real_dir(&tap_dir, "hub tap directory")?;
                        let tap_snap = tap_dir.join("snapshot.json");
                        match fs::symlink_metadata(&tap_snap) {
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => {
                                return Err(DaemonError::Policy(format!(
                                    "cannot stat hub tap snapshot: {e}"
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
        server_now_utc_secs(),
        HubVerifyOptions::default(),
    )
    .map_err(|e| DaemonError::Policy(format!("hub snapshot verification failed: {e}")))?;
    Ok((verified, cache_dir))
}

/// Handles `rpc_kind::MARKET_SHARD_LIST` (`0x0F82`) using server-side UTC time.
pub fn handle_market_shard_list(state_dir: &Path) -> Result<MarketShardListResp, DaemonError> {
    let (verified, _) = load_verified_snapshot_for_tap(state_dir, HUB_DEFAULT_TAP_ID)?;
    Ok(MarketShardListResp {
        snapshot_version: verified.snapshot.version,
        revocation_epoch: verified.revocation.epoch,
        shards: shard_infos(&verified.snapshot.display_shards),
    })
}

/// Handles `rpc_kind::MARKET_SEARCH` (`0x0F81`) over verified snapshots or committed display shards.
pub fn handle_market_search(
    state_dir: &Path,
    req: &MarketSearchReq,
) -> Result<MarketSearchResp, DaemonError> {
    let (tap, limit) = validate_search_req(req)?;
    let (verified, cache_dir) = load_verified_snapshot_for_tap(state_dir, &tap)?;
    let needle = req.query.trim().to_ascii_lowercase();
    let shards = shard_infos(&verified.snapshot.display_shards);

    if let Some(raw_id) = req.shard_id.as_deref().filter(|s| !s.is_empty()) {
        let Some(digest) = verified
            .snapshot
            .display_shards
            .iter()
            .find(|d| d.shard_id == raw_id)
        else {
            return Err(DaemonError::Policy(
                "display shard is not committed in verified snapshot".to_owned(),
            ));
        };
        let shards_dir = cache_dir.join(HUB_SHARDS_SUBDIR);
        ensure_real_dir(&shards_dir, "display shards directory")?;
        let shard_bytes = read_confined_regular_bounded(
            &shards_dir.join(format!("{raw_id}.json")),
            MAX_MARKET_SHARD_JSON_BYTES,
            "display shard",
        )?;
        let shard: HubDisplayShard = serde_json::from_slice(&shard_bytes)
            .map_err(|e| DaemonError::Policy(format!("invalid display shard JSON: {e}")))?;
        validate_display_shard(&shard, Some(digest), Some(&shard_bytes))
            .map_err(|e| DaemonError::Policy(format!("display shard verification failed: {e}")))?;

        let mut ranked: Vec<(u8, String, MarketCatalogRowDto)> = Vec::new();
        for row in &shard.rows {
            if row.status == HubListingStatus::Tombstone && !req.include_tombstone {
                continue;
            }
            if let Some(cls) = req.class.as_deref()
                && !row.class.as_str().eq_ignore_ascii_case(cls)
            {
                continue;
            }
            if let Some(facet) = req.facet.as_deref()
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
            ranked.push((
                rank,
                row.id.clone(),
                MarketCatalogRowDto {
                    coordinate: sanitize_text(&row.coordinate),
                    id: sanitize_text(&row.id),
                    class: sanitize_text(row.class.as_str()),
                    version: sanitize_text(&row.version),
                    summary: sanitize_text(&row.summary),
                    license_spdx: sanitize_text(&row.license_spdx),
                    trust_tier: format_trust_tier(row.trust_tier).to_owned(),
                    status: format_listing_status(row.status).to_owned(),
                    byte_size: row.byte_size,
                    sha256: sanitize_text(&row.sha256),
                    install_command: row.install_command().map(|cmd| sanitize_text(&cmd)),
                },
            ));
        }
        ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let total_matched = u32::try_from(ranked.len()).unwrap_or(u32::MAX);
        let rows = ranked
            .into_iter()
            .take(limit)
            .map(|(_, _, row)| row)
            .collect();
        return Ok(MarketSearchResp {
            tap: sanitize_text(&tap),
            snapshot_version: verified.snapshot.version,
            revocation_epoch: verified.revocation.epoch,
            total_matched,
            rows,
            shards,
            source: "verified_display_shard".to_owned(),
        });
    }

    let mut ranked: Vec<(u8, String, MarketCatalogRowDto)> = Vec::new();
    for entry in verified.manifests.values() {
        let m = &entry.manifest;
        if let Some(cls) = req.class.as_deref()
            && !m.class.as_str().eq_ignore_ascii_case(cls)
        {
            continue;
        }
        if let Some(facet) = req.facet.as_deref()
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
        let coordinate = sanitize_text(&format!("{tap}/{}@{}", m.id, m.version));
        ranked.push((
            rank,
            m.id.clone(),
            MarketCatalogRowDto {
                install_command: Some(format!("srx plugin add {coordinate}")),
                coordinate,
                id: sanitize_text(&m.id),
                class: sanitize_text(m.class.as_str()),
                version: sanitize_text(&m.version),
                summary: String::new(),
                license_spdx: sanitize_text(&m.license_spdx),
                trust_tier: "signed_manifest".to_owned(),
                status: "active".to_owned(),
                byte_size: m.byte_size,
                sha256: sanitize_text(&m.sha256),
            },
        ));
    }
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let total_matched = u32::try_from(ranked.len()).unwrap_or(u32::MAX);
    let rows = ranked
        .into_iter()
        .take(limit)
        .map(|(_, _, row)| row)
        .collect();
    Ok(MarketSearchResp {
        tap: sanitize_text(&tap),
        snapshot_version: verified.snapshot.version,
        revocation_epoch: verified.revocation.epoch,
        total_matched,
        rows,
        shards,
        source: "verified_snapshot".to_owned(),
    })
}

#[cfg(test)]
mod market_hardening_tests {
    use super::*;

    #[test]
    fn sanitize_text_and_shard_id_strip_ansi_unicode_tags_and_trailing_dots() {
        assert_eq!(
            sanitize_text("\x1b[31mplug\x1b[0m\x1b]0;spoof\x07\u{202E}\u{E0041}-v1"),
            "plug-v1"
        );
        assert!(has_control_or_bidi("query\u{E0041}"));
        assert!(validate_shard_id("shard-01.").is_err());
        assert!(validate_shard_id("shard-01").is_ok());
    }
}
