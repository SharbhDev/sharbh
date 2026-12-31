//! `BEP 52` Merkle pointers, `BEP 27` private lock, and `EgressTier` discovery policy
//! (`FF-105`, `COL-02`, `CLB-04`).

use super::bencode::{BEP52_BLOCK_BYTES, bep52_sha256_pair};
use super::{BlobPointer, BlobSwarm, CollabError, hex_encode};
use sha2::{Digest, Sha256};
use srx_proto::EgressTier;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;
use subtle::ConstantTimeEq;

/// Maximum `.srx/blobs/<name>.torrent` pointer size (`2048` bytes).
pub const MAX_TORRENT_POINTER_BYTES: usize = 2048;
/// Default `BEP 52` piece length (`16 KiB`).
pub const DEFAULT_PIECE_LENGTH: usize = 16 * 1024;
/// Minimum permitted `BEP 52` piece length (`16 KiB`).
pub const MIN_PIECE_LENGTH: u32 = 16 * 1024;
/// Maximum permitted `BEP 52` piece length (`16 MiB`).
pub const MAX_PIECE_LENGTH: u32 = 16 * 1024 * 1024;
/// Maximum entries held in [`LocalBlobSwarm`]'s in-memory CAS.
pub const MAX_SWARM_CAS_ENTRIES: usize = 256;
const MAX_POINTER_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

fn validate_blob_name(name: &str) -> Result<(), CollabError> {
    if name
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
        || name.trim().is_empty()
        || name.len() > 255
        || matches!(name, "." | "..")
        || name.ends_with('.')
        || name.ends_with(' ')
        || name.contains(['/', '\\', '\0'])
    {
        return Err(CollabError::Transport(format!(
            "invalid blob name '{name}'"
        )));
    }
    Ok(())
}

fn open_regular_nofollow(file_path: &Path) -> Result<File, CollabError> {
    if file_path.as_os_str().is_empty()
        || file_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || file_path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(CollabError::Io(format!(
            "invalid pointer source path '{}'",
            file_path.display()
        )));
    }
    let pre_meta = std::fs::symlink_metadata(file_path)
        .map_err(|e| CollabError::Io(format!("stat {}: {e}", file_path.display())))?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(CollabError::Io(format!(
            "pointer source '{}' must be a regular non-symlink file",
            file_path.display()
        )));
    }
    let file = srx_sys::open_regular_read_nofollow(file_path)
        .map_err(|e| CollabError::Io(format!("open {}: {e}", file_path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| CollabError::Io(format!("stat {}: {e}", file_path.display())))?;
    if !meta.file_type().is_file() {
        return Err(CollabError::Io(format!(
            "pointer source '{}' must be a regular non-symlink file",
            file_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != pre_meta.dev() || meta.ino() != pre_meta.ino() {
            return Err(CollabError::Io(format!(
                "pointer source '{}' changed during open (TOCTOU detected)",
                file_path.display()
            )));
        }
    }
    if meta.len() > MAX_POINTER_SOURCE_BYTES {
        return Err(CollabError::PointerTooLarge {
            bytes: usize::try_from(meta.len()).unwrap_or(usize::MAX),
            max_bytes: MAX_POINTER_SOURCE_BYTES as usize,
        });
    }
    Ok(file)
}

/// Exact discovery rules mapped from `specs/collab.md` §3.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryPolicy {
    pub private_required: bool,
    pub allow_dht_bep5: bool,
    pub allow_pex: bool,
    pub allow_lan_bep14: bool,
    pub allow_relay: bool,
}

impl DiscoveryPolicy {
    /// Returns the fail-closed discovery policy for `(tier, public_release)`.
    pub const fn for_tier(tier: EgressTier, public_release: bool) -> Self {
        match tier {
            EgressTier::AirgapLocal => Self {
                private_required: true,
                allow_dht_bep5: false,
                allow_pex: false,
                allow_lan_bep14: false,
                allow_relay: false,
            },
            EgressTier::LanVpnMesh => Self {
                private_required: true,
                allow_dht_bep5: false,
                allow_pex: false,
                allow_lan_bep14: true,
                allow_relay: true,
            },
            EgressTier::InternetRelay => Self {
                private_required: !public_release,
                allow_dht_bep5: public_release,
                allow_pex: public_release,
                allow_lan_bep14: true,
                allow_relay: true,
            },
        }
    }
}

/// Computes the `BEP 52` `pieces root`: a SHA-256 binary Merkle tree over `16 KiB` blocks.
///
/// `BEP 52` sets the leaf hashes after the end of the file to zero, so the leaf layer grows to
/// a power of two. The root does not depend on `piece_length`. An empty input returns
/// `SHA-256` of the empty input.
pub fn compute_bep52_merkle_root(bytes: &[u8], _piece_length: usize) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = if bytes.is_empty() {
        vec![Sha256::digest([]).into()]
    } else {
        bytes
            .chunks(BEP52_BLOCK_BYTES)
            .map(|c| Sha256::digest(c).into())
            .collect()
    };
    level.resize(level.len().next_power_of_two(), [0u8; 32]);
    while level.len() > 1 {
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[left, right]| bep52_sha256_pair(left, right))
            .collect();
    }
    level[0]
}

fn encode_bencode_pointer(
    name: &str,
    root: &[u8; 32],
    total_bytes: u64,
    piece_len: u32,
    private_flag: bool,
) -> Vec<u8> {
    let priv_num = u8::from(private_flag);
    let root_hex = hex_encode(root);
    format!(
        "d4:infod6:lengthi{total_bytes}e12:meta versioni2e4:name{}:{name}12:piece lengthi{piece_len}e11:pieces root64:{root_hex}7:privatei{priv_num}eee",
        name.len()
    )
    .into_bytes()
}

/// In-memory `BEP 52` swarm engine enforcing `BEP 27`, pointer caps, and Merkle verification.
#[derive(Default)]
pub struct LocalBlobSwarm {
    cas: Mutex<BTreeMap<[u8; 32], Vec<u8>>>,
}

impl LocalBlobSwarm {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts raw bytes under `root` for seeding or Byzantine fault-injection tests.
    pub fn put_raw_block(&self, root: [u8; 32], bytes: Vec<u8>) -> Result<(), CollabError> {
        if bytes.len() as u64 > MAX_POINTER_SOURCE_BYTES {
            return Err(CollabError::PointerTooLarge {
                bytes: bytes.len(),
                max_bytes: MAX_POINTER_SOURCE_BYTES as usize,
            });
        }
        let mut cas = self
            .cas
            .lock()
            .map_err(|_| CollabError::Storage("swarm CAS mutex poisoned".to_owned()))?;
        if !cas.contains_key(&root) && cas.len() >= MAX_SWARM_CAS_ENTRIES {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: cas.len() + 1,
                limit_bytes: MAX_SWARM_CAS_ENTRIES,
            });
        }
        cas.insert(root, bytes);
        Ok(())
    }
}

impl BlobSwarm for LocalBlobSwarm {
    fn create_pointer(
        &self,
        file_path: &Path,
        public_release: bool,
    ) -> Result<BlobPointer, CollabError> {
        let file = open_regular_nofollow(file_path)?;
        let mut bytes = Vec::new();
        file.take(MAX_POINTER_SOURCE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| CollabError::Io(format!("read {}: {e}", file_path.display())))?;
        if bytes.len() as u64 > MAX_POINTER_SOURCE_BYTES {
            return Err(CollabError::PointerTooLarge {
                bytes: bytes.len(),
                max_bytes: MAX_POINTER_SOURCE_BYTES as usize,
            });
        }

        let name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("blob")
            .to_owned();
        validate_blob_name(&name)?;
        let root = compute_bep52_merkle_root(&bytes, DEFAULT_PIECE_LENGTH);
        let private_flag = !public_release;
        let torrent_bytes = encode_bencode_pointer(
            &name,
            &root,
            bytes.len() as u64,
            DEFAULT_PIECE_LENGTH as u32,
            private_flag,
        );
        if torrent_bytes.len() > MAX_TORRENT_POINTER_BYTES {
            return Err(CollabError::PointerTooLarge {
                bytes: torrent_bytes.len(),
                max_bytes: MAX_TORRENT_POINTER_BYTES,
            });
        }

        let source_len = bytes.len() as u64;
        self.put_raw_block(root, bytes)?;
        Ok(BlobPointer {
            name,
            pieces_root_sha256: root,
            total_bytes: source_len,
            piece_length: DEFAULT_PIECE_LENGTH as u32,
            private_flag,
            public_release,
            torrent_bytes,
        })
    }

    fn validate_pointer(&self, ptr: &BlobPointer, tier: EgressTier) -> Result<(), CollabError> {
        if ptr.torrent_bytes.len() > MAX_TORRENT_POINTER_BYTES {
            return Err(CollabError::PointerTooLarge {
                bytes: ptr.torrent_bytes.len(),
                max_bytes: MAX_TORRENT_POINTER_BYTES,
            });
        }
        let policy = DiscoveryPolicy::for_tier(tier, ptr.public_release);
        if ptr.public_release && !policy.allow_dht_bep5 {
            return Err(CollabError::PublicDhtDenied { tier });
        }
        if policy.private_required && !ptr.private_flag {
            return Err(CollabError::PrivateFlagMissing);
        }
        validate_blob_name(&ptr.name)?;
        if ptr.total_bytes > MAX_POINTER_SOURCE_BYTES {
            return Err(CollabError::PointerTooLarge {
                bytes: usize::try_from(ptr.total_bytes).unwrap_or(usize::MAX),
                max_bytes: MAX_POINTER_SOURCE_BYTES as usize,
            });
        }
        if !(MIN_PIECE_LENGTH..=MAX_PIECE_LENGTH).contains(&ptr.piece_length)
            || !ptr.piece_length.is_power_of_two()
        {
            return Err(CollabError::Transport(format!(
                "invalid BEP 52 piece length {}",
                ptr.piece_length
            )));
        }
        let expected_bencode = encode_bencode_pointer(
            &ptr.name,
            &ptr.pieces_root_sha256,
            ptr.total_bytes,
            ptr.piece_length,
            ptr.private_flag,
        );
        if ptr.torrent_bytes != expected_bencode {
            return Err(CollabError::SignatureInvalid {
                op_id_hex: hex_encode(&ptr.pieces_root_sha256),
            });
        }
        Ok(())
    }

    fn fetch_to_cas(&self, ptr: &BlobPointer, tier: EgressTier) -> Result<[u8; 32], CollabError> {
        self.validate_pointer(ptr, tier)?;
        let cas = self
            .cas
            .lock()
            .map_err(|_| CollabError::Storage("swarm CAS mutex poisoned".to_owned()))?;
        let data = cas
            .get(&ptr.pieces_root_sha256)
            .ok_or_else(|| CollabError::Transport("blob missing from swarm".to_owned()))?;
        if data.len() as u64 != ptr.total_bytes {
            return Err(CollabError::SignatureInvalid {
                op_id_hex: hex_encode(&ptr.pieces_root_sha256),
            });
        }
        let actual = compute_bep52_merkle_root(data, ptr.piece_length as usize);
        if !bool::from(actual.ct_eq(&ptr.pieces_root_sha256)) {
            return Err(CollabError::SignatureInvalid {
                op_id_hex: hex_encode(&ptr.pieces_root_sha256),
            });
        }
        Ok(actual)
    }

    fn seed_from_cas(&self, ptr: &BlobPointer, tier: EgressTier) -> Result<(), CollabError> {
        let _ = self.fetch_to_cas(ptr, tier)?;
        Ok(())
    }
}

const BLOB_POINTER_SIGN_DOMAIN: &[u8] = b"SRX-BLOB-POINTER-SSHSIG-V1\0";
const MAX_HINT_URLS: usize = 32;
const MAX_HINT_URL_BYTES: usize = 512;
const MAX_AUDIT_URL_BYTES: usize = 512;

fn reject_toml_floats_or_dates(val: &toml::Value) -> Result<(), CollabError> {
    match val {
        toml::Value::Float(_) | toml::Value::Datetime(_) => Err(CollabError::Transport(
            "TOML floats and datetimes are forbidden in blob pointer manifests".to_owned(),
        )),
        toml::Value::Array(items) => {
            for item in items {
                reject_toml_floats_or_dates(item)?;
            }
            Ok(())
        }
        toml::Value::Table(map) => {
            for v in map.values() {
                reject_toml_floats_or_dates(v)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_nonzero_lower_hex(s: &str, expected_len: usize) -> bool {
    is_lower_hex_len(s, expected_len) && s.bytes().any(|b| b != b'0')
}

fn validate_hint_urls(urls: &[String], label: &str) -> Result<(), CollabError> {
    if urls.len() > MAX_HINT_URLS {
        return Err(CollabError::Transport(format!(
            "blob pointer {label} hints exceed {MAX_HINT_URLS}"
        )));
    }
    for u in urls {
        if u.is_empty()
            || u.len() > MAX_HINT_URL_BYTES
            || u.chars()
                .any(|c| c.is_control() || c.is_whitespace() || crate::is_invisible_format(c))
            || !u
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        {
            return Err(CollabError::Transport(format!(
                "invalid blob pointer {label} hint URL"
            )));
        }
    }
    Ok(())
}

fn validate_blob_pointer_manifest(
    manifest: &srx_proto::BlobPointerManifest,
) -> Result<(), CollabError> {
    if manifest.schema_version != srx_proto::BLOB_POINTER_SCHEMA_VERSION {
        return Err(CollabError::Transport(format!(
            "unsupported blob pointer schema_version {}",
            manifest.schema_version
        )));
    }
    validate_blob_name(&manifest.name)?;
    if !(srx_proto::MIN_BLOB_PIECE_LENGTH..=srx_proto::MAX_BLOB_PIECE_LENGTH)
        .contains(&manifest.piece_length)
        || !manifest.piece_length.is_power_of_two()
    {
        return Err(CollabError::Transport(format!(
            "invalid piece_length {}",
            manifest.piece_length
        )));
    }
    if manifest.file_count == 0 || manifest.file_count > srx_proto::MAX_BLOB_FILE_COUNT {
        return Err(CollabError::Transport(format!(
            "invalid file_count {}",
            manifest.file_count
        )));
    }
    let piece_count = manifest
        .total_bytes
        .div_ceil(u64::from(manifest.piece_length));
    if piece_count > u64::from(srx_proto::MAX_BLOB_PIECE_COUNT) {
        return Err(CollabError::Transport(format!(
            "piece count {piece_count} exceeds {}",
            srx_proto::MAX_BLOB_PIECE_COUNT
        )));
    }
    if !is_nonzero_lower_hex(&manifest.digests.btmh_sha256, 64)
        || !is_nonzero_lower_hex(&manifest.digests.iroh_blake3, 64)
    {
        return Err(CollabError::Transport(
            "btmh_sha256 and iroh_blake3 must be non-zero lowercase 64-hex digests".to_owned(),
        ));
    }
    if let Some(btih) = &manifest.digests.btih_sha1
        && !is_nonzero_lower_hex(btih, 40)
    {
        return Err(CollabError::Transport(
            "btih_sha1 must be non-zero lowercase 40-hex digest".to_owned(),
        ));
    }
    if let Some(file_sha) = &manifest.digests.file_sha256
        && !is_nonzero_lower_hex(file_sha, 64)
    {
        return Err(CollabError::Transport(
            "file_sha256 must be non-zero lowercase 64-hex digest".to_owned(),
        ));
    }
    if let Some(meta_b3) = &manifest.torrent_meta_blake3
        && !is_nonzero_lower_hex(meta_b3, 64)
    {
        return Err(CollabError::Transport(
            "torrent_meta_blake3 must be non-zero lowercase 64-hex digest".to_owned(),
        ));
    }
    validate_hint_urls(&manifest.hints.trackers, "tracker")?;
    validate_hint_urls(&manifest.hints.webseeds, "webseed")?;
    Ok(())
}

/// Parses and validates a canonical `.srx/blobs/<name>.toml` pointer manifest (`<= 4 KiB`).
pub fn parse_blob_pointer_toml(raw: &str) -> Result<srx_proto::BlobPointerManifest, CollabError> {
    if raw.len() > srx_proto::MAX_BLOB_POINTER_BYTES {
        return Err(CollabError::PointerTooLarge {
            bytes: raw.len(),
            max_bytes: srx_proto::MAX_BLOB_POINTER_BYTES,
        });
    }
    let val: toml::Value = toml::from_str(raw)
        .map_err(|e| CollabError::Transport(format!("malformed blob pointer TOML: {e}")))?;
    reject_toml_floats_or_dates(&val)?;
    let manifest: srx_proto::BlobPointerManifest = val
        .try_into()
        .map_err(|e| CollabError::Transport(format!("invalid blob pointer fields: {e}")))?;
    validate_blob_pointer_manifest(&manifest)?;
    Ok(manifest)
}

/// Serializes a validated [`srx_proto::BlobPointerManifest`] into canonical TOML (`<= 4 KiB`).
pub fn encode_blob_pointer_toml(
    manifest: &srx_proto::BlobPointerManifest,
) -> Result<String, CollabError> {
    validate_blob_pointer_manifest(manifest)?;
    let encoded = toml::to_string(manifest)
        .map_err(|e| CollabError::Transport(format!("encode blob pointer TOML: {e}")))?;
    if encoded.len() > srx_proto::MAX_BLOB_POINTER_BYTES {
        return Err(CollabError::PointerTooLarge {
            bytes: encoded.len(),
            max_bytes: srx_proto::MAX_BLOB_POINTER_BYTES,
        });
    }
    Ok(encoded)
}

/// Serializes manifest fields (excluding `sshsig` and advisory `hints`) to RFC 8785 `JCS`.
pub fn blob_manifest_signing_jcs(
    manifest: &srx_proto::BlobPointerManifest,
) -> Result<String, CollabError> {
    let mut obj = serde_json::Map::new();
    obj.insert(
        "schema_version".to_owned(),
        serde_json::json!(manifest.schema_version),
    );
    obj.insert("name".to_owned(), serde_json::json!(manifest.name));
    obj.insert("private".to_owned(), serde_json::json!(manifest.private));
    obj.insert(
        "total_bytes".to_owned(),
        serde_json::json!(manifest.total_bytes),
    );
    obj.insert(
        "piece_length".to_owned(),
        serde_json::json!(manifest.piece_length),
    );
    obj.insert(
        "file_count".to_owned(),
        serde_json::json!(manifest.file_count),
    );
    obj.insert(
        "artifact_kind".to_owned(),
        serde_json::to_value(manifest.artifact_kind)
            .map_err(|e| CollabError::Transport(format!("artifact_kind json: {e}")))?,
    );
    obj.insert(
        "digests".to_owned(),
        serde_json::to_value(&manifest.digests)
            .map_err(|e| CollabError::Transport(format!("digests json: {e}")))?,
    );
    if let Some(meta) = &manifest.torrent_meta_blake3 {
        obj.insert("torrent_meta_blake3".to_owned(), serde_json::json!(meta));
    }
    crate::to_jcs(&serde_json::Value::Object(obj))
        .map_err(|e| CollabError::Transport(format!("JCS canonicalization failed: {e}")))
}

/// Signs a blob pointer manifest using domain-separated Ed25519 `SSHSIG` armor.
pub fn sign_blob_pointer_manifest(
    manifest: &mut srx_proto::BlobPointerManifest,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<(), CollabError> {
    use ed25519_dalek::Signer;
    validate_blob_pointer_manifest(manifest)?;
    let jcs = blob_manifest_signing_jcs(manifest)?;
    let mut payload = Vec::with_capacity(BLOB_POINTER_SIGN_DOMAIN.len() + jcs.len());
    payload.extend_from_slice(BLOB_POINTER_SIGN_DOMAIN);
    payload.extend_from_slice(jcs.as_bytes());
    let sig = signing_key.sign(&payload);
    manifest.sshsig = Some(super::encode_sshsig_armor(&sig.to_bytes()));
    Ok(())
}

/// Verifies a blob pointer manifest's `SSHSIG` against any key in `allowed_keys`.
pub fn verify_blob_pointer_manifest(
    manifest: &srx_proto::BlobPointerManifest,
    allowed_keys: &[ed25519_dalek::VerifyingKey],
) -> Result<(), CollabError> {
    validate_blob_pointer_manifest(manifest)?;
    let op_id_hex = manifest.digests.iroh_blake3.clone();
    let Some(armor) = manifest.sshsig.as_deref() else {
        return Err(CollabError::SignatureInvalid { op_id_hex });
    };
    let sig_bytes = super::decode_sshsig_armor(armor, &op_id_hex)?;
    if sig_bytes == [0u8; 64] {
        return Err(CollabError::SignatureInvalid { op_id_hex });
    }
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    let jcs = blob_manifest_signing_jcs(manifest)?;
    let mut payload = Vec::with_capacity(BLOB_POINTER_SIGN_DOMAIN.len() + jcs.len());
    payload.extend_from_slice(BLOB_POINTER_SIGN_DOMAIN);
    payload.extend_from_slice(jcs.as_bytes());
    for vk in allowed_keys {
        if !vk.is_weak() && vk.verify_strict(&payload, &sig).is_ok() {
            return Ok(());
        }
    }
    Err(CollabError::SignatureInvalid { op_id_hex })
}

/// Fails closed when a pure-v2 manifest (`btih_sha1 == None`) has zero supported fetch paths.
pub fn check_v2_peer_wire_support(
    manifest: &srx_proto::BlobPointerManifest,
    has_iroh_peer: bool,
    has_allowlisted_webseed: bool,
    bt_enabled: bool,
) -> Result<(), srx_proto::BlobError> {
    if manifest.digests.btih_sha1.is_none()
        && !has_iroh_peer
        && !has_allowlisted_webseed
        && !bt_enabled
    {
        return Err(srx_proto::BlobError::V2WirePeersUnsupported);
    }
    Ok(())
}

/// Strips `user:pass@`, `?query`, `#fragment`, and control/BiDi chars from URLs before logging
/// or writing audit events (`ADR-0016`).
pub fn sanitize_url_for_audit(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
        .collect();
    let without_frag = cleaned.split('#').next().unwrap_or("");
    let without_query = without_frag.split('?').next().unwrap_or("");
    let result = if let Some((scheme, rest)) = without_query.split_once("://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => rest.split_at(idx),
            None => (rest, ""),
        };
        let host_only = match authority.rfind('@') {
            Some(idx) => &authority[idx + 1..],
            None => authority,
        };
        format!("{scheme}://{host_only}{path}")
    } else {
        without_query.to_owned()
    };
    if result.len() <= MAX_AUDIT_URL_BYTES {
        return result;
    }
    let mut end = MAX_AUDIT_URL_BYTES;
    while !result.is_char_boundary(end) {
        end -= 1;
    }
    result[..end].to_owned()
}

fn compute_layer_shard_digest(
    model_id: &str,
    stage_index: u16,
    start_layer: u16,
    end_layer: u16,
    stage_digests: &[[u8; 32]],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"sharbh/tensor-shard/v1\0");
    hasher.update((model_id.len() as u64).to_le_bytes());
    hasher.update(model_id.as_bytes());
    hasher.update(stage_index.to_le_bytes());
    hasher.update(start_layer.to_le_bytes());
    hasher.update(end_layer.to_le_bytes());
    hasher.update((stage_digests.len() as u64).to_le_bytes());
    for d in stage_digests {
        hasher.update(d);
    }
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Builds deterministic `HashSeq` shard descriptors for a contiguous Phase 2 pipeline plan.
pub fn build_layer_shard_map(
    model_id: &str,
    layer_digests: &[[u8; 32]],
    layer_sizes: &[u64],
    stages: &[srx_proto::PipelineStagePlan],
) -> Result<Vec<srx_proto::TensorShardDescriptor>, CollabError> {
    if model_id.trim().is_empty()
        || model_id
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(CollabError::Transport(
            "invalid model_id for shard map".to_owned(),
        ));
    }
    if layer_digests.is_empty() || layer_digests.len() != layer_sizes.len() {
        return Err(CollabError::Transport(
            "layer digests and sizes must be non-empty and equal length".to_owned(),
        ));
    }
    if stages.is_empty() {
        return Err(CollabError::Transport(
            "stages must be non-empty".to_owned(),
        ));
    }
    let total_layers = layer_digests.len();
    let mut cursor: usize = 0;
    let mut out = Vec::with_capacity(stages.len());
    for (idx, st) in stages.iter().enumerate() {
        let start = usize::from(st.start_layer);
        let end = usize::from(st.end_layer);
        if usize::from(st.stage_index) != idx
            || start != cursor
            || end <= start
            || end > total_layers
        {
            return Err(CollabError::Transport(format!(
                "invalid contiguous stage coverage at stage {idx}: [{start}..{end}) expected start {cursor} within {total_layers}"
            )));
        }
        let slice_digests = &layer_digests[start..end];
        let mut byte_len: u64 = 0;
        for sz in &layer_sizes[start..end] {
            byte_len = byte_len
                .checked_add(*sz)
                .ok_or_else(|| CollabError::Transport("shard byte_len overflow".to_owned()))?;
        }
        let shard_sha256 = compute_layer_shard_digest(
            model_id,
            st.stage_index,
            st.start_layer,
            st.end_layer,
            slice_digests,
        );
        out.push(srx_proto::TensorShardDescriptor {
            model_id: model_id.to_owned(),
            stage_index: st.stage_index,
            start_layer: st.start_layer,
            end_layer: st.end_layer,
            shard_sha256,
            byte_len,
        });
        cursor = end;
    }
    if cursor != total_layers {
        return Err(CollabError::Transport(format!(
            "shard map ended at layer {cursor}, expected {total_layers}"
        )));
    }
    Ok(out)
}

/// Verifies a stage's layer digests and sizes against its `HashSeq` descriptor in constant time.
pub fn verify_layer_shard(
    descriptor: &srx_proto::TensorShardDescriptor,
    stage_layer_digests: &[[u8; 32]],
    stage_layer_sizes: &[u64],
) -> bool {
    let expected_len = usize::from(descriptor.end_layer.saturating_sub(descriptor.start_layer));
    if expected_len == 0
        || stage_layer_digests.len() != expected_len
        || stage_layer_sizes.len() != expected_len
    {
        return false;
    }
    let mut byte_len: u64 = 0;
    for sz in stage_layer_sizes {
        let Some(next) = byte_len.checked_add(*sz) else {
            return false;
        };
        byte_len = next;
    }
    if byte_len != descriptor.byte_len {
        return false;
    }
    let actual = compute_layer_shard_digest(
        &descriptor.model_id,
        descriptor.stage_index,
        descriptor.start_layer,
        descriptor.end_layer,
        stage_layer_digests,
    );
    bool::from(actual.ct_eq(&descriptor.shard_sha256))
}

/// Maximum accepted `BEP 52` `magnet:` URI byte length (`4 KiB`).
pub const MAX_MAGNET_URI_BYTES: usize = 4096;

/// Parsed, fail-closed `BEP 52` BitTorrent v2 `magnet:` URI (`ADR-0016`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMagnetV2 {
    pub btmh_sha256: String,
    pub btih_sha1: Option<String>,
    pub display_name: Option<String>,
    pub total_bytes: Option<u64>,
    pub trackers: Vec<String>,
    pub webseeds: Vec<String>,
}

fn percent_decode_utf8(raw: &str) -> Result<String, CollabError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hi = bytes
                    .get(i + 1)
                    .copied()
                    .ok_or_else(|| CollabError::Transport("truncated percent-escape".to_owned()))?;
                let lo = bytes
                    .get(i + 2)
                    .copied()
                    .ok_or_else(|| CollabError::Transport("truncated percent-escape".to_owned()))?;
                let val = (decode_hex_nibble(hi)? << 4) | decode_hex_nibble(lo)?;
                out.push(val);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out)
        .map_err(|_| CollabError::Transport("magnet parameter is not valid UTF-8".to_owned()))
}

fn decode_hex_nibble(b: u8) -> Result<u8, CollabError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CollabError::Transport(
            "invalid hex digit in percent-escape".to_owned(),
        )),
    }
}

/// Parses a `BEP 52` v2 (or v2+v1 hybrid) `magnet:` URI, strictly rejecting v1-only `btih`,
/// conflicting duplicate `btmh` values, oversized URIs, control/BiDi chars, and path traversal.
pub fn parse_magnet_v2_uri(raw: &str) -> Result<ParsedMagnetV2, CollabError> {
    if raw.len() > MAX_MAGNET_URI_BYTES {
        return Err(CollabError::PointerTooLarge {
            bytes: raw.len(),
            max_bytes: MAX_MAGNET_URI_BYTES,
        });
    }
    if raw
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(CollabError::Transport(
            "magnet URI contains control or invisible BiDi characters".to_owned(),
        ));
    }
    let Some((scheme, query)) = raw.split_once(":?") else {
        return Err(CollabError::Transport(
            "magnet URI must begin with 'magnet:?'".to_owned(),
        ));
    };
    if !scheme.eq_ignore_ascii_case("magnet") {
        return Err(CollabError::Transport(
            "magnet URI must begin with 'magnet:?'".to_owned(),
        ));
    }

    let mut btmh_sha256: Option<String> = None;
    let mut btih_sha1: Option<String> = None;
    let mut display_name: Option<String> = None;
    let mut total_bytes: Option<u64> = None;
    let mut trackers = Vec::new();
    let mut webseeds = Vec::new();

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, raw_val) = match pair.split_once('=') {
            Some(kv) => kv,
            None => continue,
        };
        let val = percent_decode_utf8(raw_val)?;
        if val
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(CollabError::Transport(
                "decoded magnet parameter contains control or invisible chars".to_owned(),
            ));
        }
        match key.to_ascii_lowercase().as_str() {
            "xt" => {
                if let Some(hex_part) = val
                    .strip_prefix("urn:btmh:1220")
                    .or_else(|| val.strip_prefix("URN:BTMH:1220"))
                {
                    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(CollabError::Transport(
                            "BEP 52 xt=urn:btmh:1220 digest must be 64 hex chars".to_owned(),
                        ));
                    }
                    let lower = hex_part.to_ascii_lowercase();
                    if let Some(prev) = &btmh_sha256 {
                        if prev != &lower {
                            return Err(CollabError::Transport(
                                "conflicting duplicate btmh digests in magnet URI".to_owned(),
                            ));
                        }
                    } else {
                        btmh_sha256 = Some(lower);
                    }
                } else if let Some(hex_part) = val
                    .strip_prefix("urn:btih:")
                    .or_else(|| val.strip_prefix("URN:BTIH:"))
                {
                    if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(CollabError::Transport(
                            "hybrid xt=urn:btih digest must be 40 hex chars".to_owned(),
                        ));
                    }
                    let lower = hex_part.to_ascii_lowercase();
                    if let Some(prev) = &btih_sha1 {
                        if prev != &lower {
                            return Err(CollabError::Transport(
                                "conflicting duplicate btih digests in magnet URI".to_owned(),
                            ));
                        }
                    } else {
                        btih_sha1 = Some(lower);
                    }
                }
            }
            "dn" => {
                if val.is_empty()
                    || val.contains('/')
                    || val.contains('\\')
                    || val.split('/').any(|s| s == "..")
                    || val == ".."
                    || val == "."
                {
                    return Err(CollabError::Transport(
                        "magnet dn display name contains unsafe path characters".to_owned(),
                    ));
                }
                display_name = Some(val);
            }
            "xl" => {
                let parsed: u64 = val
                    .parse()
                    .map_err(|_| CollabError::Transport("invalid magnet xl length".to_owned()))?;
                total_bytes = Some(parsed);
            }
            "tr" => {
                if trackers.len() < 32 {
                    trackers.push(val);
                }
            }
            "ws" if webseeds.len() < 16 => {
                webseeds.push(val);
            }
            _ => {}
        }
    }

    let Some(btmh_sha256) = btmh_sha256 else {
        return Err(CollabError::Transport(
            "v1-only or missing BEP 52 xt=urn:btmh:1220<64-hex> magnet URI rejected".to_owned(),
        ));
    };

    Ok(ParsedMagnetV2 {
        btmh_sha256,
        btih_sha1,
        display_name,
        total_bytes,
        trackers,
        webseeds,
    })
}

#[cfg(test)]
mod layer_shard_tests {
    use super::*;
    use srx_proto::PipelineStagePlan;

    #[test]
    fn hashseq_shard_map_is_deterministic_and_rejects_tampering_and_gaps() {
        let digests = [[1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]];
        let sizes = [100u64, 150, 200, 250];
        let stages = [
            PipelineStagePlan {
                stage_index: 0,
                stage_count: 2,
                start_layer: 0,
                end_layer: 2,
                owns_embedding: true,
                owns_lm_head: false,
            },
            PipelineStagePlan {
                stage_index: 1,
                stage_count: 2,
                start_layer: 2,
                end_layer: 4,
                owns_embedding: false,
                owns_lm_head: true,
            },
        ];
        let map_a = build_layer_shard_map("qwen2.5-coder", &digests, &sizes, &stages);
        let map_b = build_layer_shard_map("qwen2.5-coder", &digests, &sizes, &stages);
        assert!(map_a.is_ok());
        assert_eq!(map_a.as_ref().ok(), map_b.as_ref().ok());
        let Ok(descs) = map_a else {
            return;
        };
        assert_eq!(descs.len(), 2);
        assert_eq!(descs[0].byte_len, 250);
        assert_eq!(descs[1].byte_len, 450);
        assert!(verify_layer_shard(&descs[0], &digests[0..2], &sizes[0..2]));
        assert!(verify_layer_shard(&descs[1], &digests[2..4], &sizes[2..4]));

        let mut tampered = digests;
        tampered[1][0] ^= 0x01;
        assert!(!verify_layer_shard(
            &descs[0],
            &tampered[0..2],
            &sizes[0..2]
        ));
        assert!(!verify_layer_shard(&descs[0], &digests[0..2], &[100, 151]));

        let gapped = [
            stages[0],
            PipelineStagePlan {
                start_layer: 3,
                ..stages[1]
            },
        ];
        assert!(build_layer_shard_map("qwen2.5-coder", &digests, &sizes, &gapped).is_err());

        let short = [stages[0]];
        assert!(build_layer_shard_map("qwen2.5-coder", &digests, &sizes, &short).is_err());
    }
}

#[cfg(test)]
mod bep52_root_tests {
    use super::*;
    use crate::collab::bencode::compute_bep52_file_piece_hashes;

    /// Returns the root that `srx blob import` writes to `btmh_sha256`.
    fn import_root(bytes: &[u8]) -> [u8; 32] {
        match compute_bep52_file_piece_hashes(bytes, MIN_PIECE_LENGTH) {
            Ok((Some(root), _)) => root,
            // Import keeps `SHA-256` of the empty input for an empty file.
            Ok((None, _)) => Sha256::digest([]).into(),
            Err(e) => panic!("compute_bep52_file_piece_hashes({}): {e}", bytes.len()),
        }
    }

    #[test]
    fn swarm_root_matches_bep52_import_root_for_every_leaf_count() {
        let lens = [
            0usize, 1, 16_384, 65_536, 65_537, 81_920, 98_304, 131_073, 229_376,
        ];
        for piece_length in [DEFAULT_PIECE_LENGTH, 4 * DEFAULT_PIECE_LENGTH] {
            for len in lens {
                let d: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
                assert_eq!(
                    compute_bep52_merkle_root(&d, piece_length),
                    import_root(&d),
                    "len {len}, piece_length {piece_length}"
                );
            }
        }
    }
}
