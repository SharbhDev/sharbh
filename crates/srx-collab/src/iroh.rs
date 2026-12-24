//! Authenticated `iroh 1.7.0` + `iroh-blobs 0.105.0` private team swarm transport (`ADR-0016`).

use crate::CollabError;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{Connection, presets};
use iroh::protocol::{ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, SecretKey};
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::{ALPN, BlobsProtocol, Hash};
use srx_proto::{EgressTier, MESH_ALPN, TENSOR_ALPN};
use srx_sandbox_sys::{apply_nocache_hint, flush_and_drop_page_cache};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path};
use zeroize::Zeroizing;

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nonblock_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

fn open_regular_nofollow_readonly(path: &Path, label: &str) -> Result<fs::File, CollabError> {
    let link_meta =
        fs::symlink_metadata(path).map_err(|e| CollabError::Io(format!("stat {label}: {e}")))?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(CollabError::Io(format!(
            "{label} must be a regular non-symlink file"
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow_flag() | unix_o_nonblock_flag());
    }
    let file = opts
        .open(path)
        .map_err(|e| CollabError::Io(format!("open {label}: {e}")))?;
    let file_meta = file
        .metadata()
        .map_err(|e| CollabError::Io(format!("fstat {label}: {e}")))?;
    if !file_meta.file_type().is_file() {
        return Err(CollabError::Io(format!(
            "opened {label} is not a regular file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (file_meta.dev(), file_meta.ino()) != (link_meta.dev(), link_meta.ino()) {
            return Err(CollabError::Io(format!(
                "{label} changed between stat and open"
            )));
        }
    }
    Ok(file)
}

fn validate_clean_path(path: &Path, label: &str) -> Result<(), CollabError> {
    if path.as_os_str().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(CollabError::Io(format!("invalid {label} path")));
    }
    Ok(())
}

fn ensure_non_symlink_dir(path: &Path, label: &str) -> Result<(), CollabError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(CollabError::Io(format!(
            "{label} is a symlink or non-directory"
        )));
    }
    fs::create_dir_all(path).map_err(|e| CollabError::Io(format!("create {label} dir: {e}")))?;
    let post = fs::symlink_metadata(path)
        .map_err(|e| CollabError::Io(format!("stat {label} dir: {e}")))?;
    if post.file_type().is_symlink() || !post.file_type().is_dir() {
        return Err(CollabError::Io(format!(
            "{label} is a symlink or non-directory"
        )));
    }
    Ok(())
}

/// Selects the fail-closed `iroh::RelayMode` for the active [`EgressTier`].
///
/// Public n0 relays (`RelayMode::Default`) are never used.
pub fn relay_mode_for_egress(
    tier: EgressTier,
    custom_relay: Option<RelayMap>,
) -> Result<RelayMode, CollabError> {
    match tier {
        EgressTier::AirgapLocal => Err(CollabError::RelayDeniedByEgress { tier }),
        EgressTier::LanVpnMesh => Ok(RelayMode::Disabled),
        EgressTier::InternetRelay => Ok(custom_relay
            .map(RelayMode::Custom)
            .unwrap_or(RelayMode::Disabled)),
    }
}

/// Loads or creates a persistent `0o600` Ed25519 mesh node secret key in `store_dir`.
pub fn load_or_create_mesh_secret_key(store_dir: &Path) -> Result<SecretKey, CollabError> {
    validate_clean_path(store_dir, "store_dir")?;
    ensure_non_symlink_dir(store_dir, "iroh store_dir")?;
    let key_path = store_dir.join("mesh_node.key");
    match fs::symlink_metadata(&key_path) {
        Ok(_) => {
            let f = open_regular_nofollow_readonly(&key_path, "mesh_node.key")?;
            let mut buf = Zeroizing::new(Vec::with_capacity(33));
            f.take(33)
                .read_to_end(&mut buf)
                .map_err(|e| CollabError::Io(format!("read mesh_node.key: {e}")))?;
            if buf.len() != 32 {
                return Err(CollabError::Io(format!(
                    "mesh_node.key has invalid length {} (expected 32)",
                    buf.len()
                )));
            }
            let mut raw = Zeroizing::new([0u8; 32]);
            raw.copy_from_slice(&buf);
            if *raw == [0u8; 32] {
                return Err(CollabError::Io(
                    "mesh_node.key must not be all zeros".to_owned(),
                ));
            }
            Ok(SecretKey::from_bytes(&raw))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = SecretKey::generate();
            let raw = Zeroizing::new(key.to_bytes());
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600)
                    .custom_flags(unix_o_nofollow_flag() | unix_o_nonblock_flag());
            }
            let mut f = opts
                .open(&key_path)
                .map_err(|err| CollabError::Io(format!("create mesh_node.key: {err}")))?;
            let fmeta = f
                .metadata()
                .map_err(|err| CollabError::Io(format!("fstat mesh_node.key: {err}")))?;
            if !fmeta.file_type().is_file() {
                return Err(CollabError::Io(
                    "created mesh_node.key is not a regular file".to_owned(),
                ));
            }
            f.write_all(raw.as_ref())
                .map_err(|err| CollabError::Io(format!("write mesh_node.key: {err}")))?;
            f.sync_all()
                .map_err(|err| CollabError::Io(format!("sync mesh_node.key: {err}")))?;
            Ok(key)
        }
        Err(e) => Err(CollabError::Io(format!("stat mesh_node.key: {e}"))),
    }
}

/// Single host `iroh` endpoint and `FsStore` wrapper for `blob-iroh` private swarms.
pub struct IrohBlobNode {
    endpoint: Endpoint,
    mem_lookup: MemoryLookup,
    router: Router,
    store: FsStore,
}

impl IrohBlobNode {
    /// Starts an isolated `iroh` endpoint (`presets::Minimal`, zero public relay/DNS leak)
    /// backed by a persistent `FsStore` at `store_dir`.
    pub async fn start(store_dir: &Path) -> Result<Self, CollabError> {
        validate_clean_path(store_dir, "store_dir")?;
        ensure_non_symlink_dir(store_dir, "iroh store_dir")?;
        let store = FsStore::load(store_dir)
            .await
            .map_err(|e| CollabError::Storage(format!("load iroh FsStore: {e}")))?;
        let mem_lookup = MemoryLookup::new();
        let endpoint = Endpoint::builder(presets::Minimal)
            .address_lookup(mem_lookup.clone())
            .bind()
            .await
            .map_err(|e| CollabError::Transport(format!("bind iroh endpoint: {e}")))?;
        let blobs = BlobsProtocol::new(&store, None);
        let router = Router::builder(endpoint.clone())
            .accept(ALPN, blobs)
            .spawn();
        Ok(Self {
            endpoint,
            mem_lookup,
            router,
            store,
        })
    }

    /// Starts a single host `iroh` endpoint multiplexing `iroh_blobs::ALPN` and `sharbh/mesh/1`.
    pub async fn start_with_mesh<H>(
        store_dir: &Path,
        mesh_handler: H,
        relay_mode: RelayMode,
    ) -> Result<Self, CollabError>
    where
        H: ProtocolHandler,
    {
        validate_clean_path(store_dir, "store_dir")?;
        ensure_non_symlink_dir(store_dir, "iroh store_dir")?;
        let secret_key = load_or_create_mesh_secret_key(store_dir)?;
        let store = FsStore::load(store_dir)
            .await
            .map_err(|e| CollabError::Storage(format!("load iroh FsStore: {e}")))?;
        let mem_lookup = MemoryLookup::new();
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(secret_key)
            .address_lookup(mem_lookup.clone())
            .relay_mode(relay_mode)
            .bind()
            .await
            .map_err(|e| CollabError::Transport(format!("bind iroh mesh endpoint: {e}")))?;
        let blobs = BlobsProtocol::new(&store, None);
        let router = Router::builder(endpoint.clone())
            .accept(ALPN, blobs)
            .accept(MESH_ALPN, mesh_handler)
            .spawn();
        Ok(Self {
            endpoint,
            mem_lookup,
            router,
            store,
        })
    }

    /// Starts a single host `iroh` endpoint multiplexing `iroh_blobs::ALPN`, `sharbh/mesh/1`,
    /// and `sharbh/tensor/1`.
    pub async fn start_with_mesh_and_tensor<M, T>(
        store_dir: &Path,
        mesh_handler: M,
        tensor_handler: T,
        relay_mode: RelayMode,
    ) -> Result<Self, CollabError>
    where
        M: ProtocolHandler,
        T: ProtocolHandler,
    {
        validate_clean_path(store_dir, "store_dir")?;
        ensure_non_symlink_dir(store_dir, "iroh store_dir")?;
        let secret_key = load_or_create_mesh_secret_key(store_dir)?;
        let store = FsStore::load(store_dir)
            .await
            .map_err(|e| CollabError::Storage(format!("load iroh FsStore: {e}")))?;
        let mem_lookup = MemoryLookup::new();
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(secret_key)
            .address_lookup(mem_lookup.clone())
            .relay_mode(relay_mode)
            .bind()
            .await
            .map_err(|e| CollabError::Transport(format!("bind iroh tensor endpoint: {e}")))?;
        let blobs = BlobsProtocol::new(&store, None);
        let router = Router::builder(endpoint.clone())
            .accept(ALPN, blobs)
            .accept(MESH_ALPN, mesh_handler)
            .accept(TENSOR_ALPN, tensor_handler)
            .spawn();
        Ok(Self {
            endpoint,
            mem_lookup,
            router,
            store,
        })
    }

    /// Registers a pre-paired peer's addressing information in the local memory lookup.
    pub fn add_peer_addr(&self, remote: EndpointAddr) {
        self.mem_lookup.add_endpoint_info(remote);
    }

    /// Opens an authenticated `sharbh/mesh/1` QUIC connection to a pre-paired peer.
    pub async fn connect_mesh(&self, remote: EndpointAddr) -> Result<Connection, CollabError> {
        let remote_id = remote.id;
        self.mem_lookup.add_endpoint_info(remote);
        self.endpoint
            .connect(remote_id, MESH_ALPN)
            .await
            .map_err(|e| CollabError::Transport(format!("connect mesh peer: {e}")))
    }

    /// Opens an authenticated `sharbh/tensor/1` QUIC connection to a pre-paired peer.
    pub async fn connect_tensor(&self, remote: EndpointAddr) -> Result<Connection, CollabError> {
        let remote_id = remote.id;
        self.mem_lookup.add_endpoint_info(remote);
        self.endpoint
            .connect(remote_id, TENSOR_ALPN)
            .await
            .map_err(|e| CollabError::Transport(format!("connect tensor peer: {e}")))
    }

    /// Returns this node's authenticated Ed25519 `EndpointId`.
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// Returns this node's reachable `EndpointAddr` for direct room `HaveBlob` exchange.
    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Imports a local regular file into `FsStore` and returns its 32-byte `BLAKE3` hash.
    pub async fn import_file(&self, path: &Path) -> Result<[u8; 32], CollabError> {
        validate_clean_path(path, "import_file")?;
        let meta = fs::symlink_metadata(path)
            .map_err(|e| CollabError::Io(format!("stat import_file: {e}")))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(CollabError::Io(
                "import_file must be a non-symlink regular file".to_owned(),
            ));
        }
        let tag = self
            .store
            .blobs()
            .add_path(path)
            .await
            .map_err(|e| CollabError::Io(format!("iroh import_file: {e}")))?;
        Ok(*tag.hash.as_bytes())
    }

    /// Registers a room-authenticated peer address, downloads `hash` over QUIC, exports it
    /// to flat `staging_slot`, and applies OS page-cache bypass hints.
    pub async fn fetch_to_staging_slot(
        &self,
        hash: [u8; 32],
        remote: EndpointAddr,
        staging_slot: &Path,
    ) -> Result<u64, CollabError> {
        if hash == [0u8; 32] {
            return Err(CollabError::Io(
                "blob hash must not be all zeros".to_owned(),
            ));
        }
        validate_clean_path(staging_slot, "staging_slot")?;
        if let Ok(meta) = fs::symlink_metadata(staging_slot)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(CollabError::Io(
                "staging_slot is a symlink or non-regular file".to_owned(),
            ));
        }
        if let Some(parent) = staging_slot.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_non_symlink_dir(parent, "staging parent")?;
        }

        let remote_id = remote.id;
        self.mem_lookup.add_endpoint_info(remote);
        self.store
            .downloader(&self.endpoint)
            .download(Hash::from_bytes(hash), vec![remote_id])
            .await
            .map_err(|e| CollabError::Transport(format!("iroh download: {e}")))?;

        let bytes_written = self
            .store
            .blobs()
            .export(Hash::from_bytes(hash), staging_slot)
            .await
            .map_err(|e| CollabError::Io(format!("iroh export staging slot: {e}")))?;

        if let Ok(file) = open_regular_nofollow_readonly(staging_slot, "staging_slot") {
            let _ = apply_nocache_hint(&file);
            let _ = flush_and_drop_page_cache(&file, 0, bytes_written);
        }
        Ok(bytes_written)
    }

    /// Shuts down router, store, and endpoint cleanly.
    pub async fn shutdown(self) -> Result<(), CollabError> {
        let _ = self.router.shutdown().await;
        let _ = self.store.shutdown().await;
        self.endpoint.close().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_or_create_mesh_secret_key_roundtrips_and_rejects_bad_files() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-collab-iroh-key-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let first =
            load_or_create_mesh_secret_key(&dir).unwrap_or_else(|e| panic!("create key: {e}"));
        let second =
            load_or_create_mesh_secret_key(&dir).unwrap_or_else(|e| panic!("reload key: {e}"));
        assert_eq!(first.public(), second.public());

        let key_path = dir.join("mesh_node.key");
        fs::write(&key_path, [0x11u8; 40]).unwrap_or_else(|e| panic!("write oversize: {e}"));
        assert!(load_or_create_mesh_secret_key(&dir).is_err());

        fs::write(&key_path, [0u8; 32]).unwrap_or_else(|e| panic!("write zeros: {e}"));
        assert!(load_or_create_mesh_secret_key(&dir).is_err());

        #[cfg(unix)]
        {
            let ext = dir.join("ext.key");
            fs::write(&ext, [0x22u8; 32]).unwrap_or_else(|e| panic!("write ext: {e}"));
            let _ = fs::remove_file(&key_path);
            std::os::unix::fs::symlink(&ext, &key_path)
                .unwrap_or_else(|e| panic!("symlink key: {e}"));
            assert!(load_or_create_mesh_secret_key(&dir).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
