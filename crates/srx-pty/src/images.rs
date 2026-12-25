//! Bounded LRU inline image cache supporting Kitty `t=d` and `OSC 1337` images.

use crate::{ImageStorageConfig, InlineImageProtocol};
use std::collections::VecDeque;

/// Maximum compressed payload size for one inline image (`4 MiB`).
pub const MAX_SINGLE_IMAGE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of cached inline images retained simultaneously.
pub const MAX_STORED_IMAGES: usize = 1_024;

/// Stored inline image record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredImage {
    pub id: u64,
    pub protocol: InlineImageProtocol,
    pub bytes: Vec<u8>,
}

/// Per-workspace-group LRU store bounded by `image_storage_limit_bytes`.
#[derive(Debug)]
pub struct InlineImageStore {
    config: ImageStorageConfig,
    entries: VecDeque<StoredImage>,
    total_bytes: u64,
    next_id: u64,
    pub evicted_count: u64,
}

impl Default for InlineImageStore {
    fn default() -> Self {
        Self::new(ImageStorageConfig::default())
    }
}

impl InlineImageStore {
    /// Creates an empty bounded inline image store.
    pub fn new(config: ImageStorageConfig) -> Self {
        Self {
            config,
            entries: VecDeque::new(),
            total_bytes: 0,
            next_id: 1,
            evicted_count: 0,
        }
    }

    /// Inserts an image payload, rejecting oversize blobs and evicting LRU entries as needed.
    pub fn insert(
        &mut self,
        protocol: InlineImageProtocol,
        bytes: Vec<u8>,
    ) -> Result<u64, &'static str> {
        if protocol == InlineImageProtocol::Iterm2Osc1337 && !self.config.allow_osc1337_fallback {
            return Err("osc1337_disabled");
        }
        if bytes.is_empty() {
            return Err("empty_image");
        }
        if bytes.len() > MAX_SINGLE_IMAGE_BYTES {
            return Err("single_image_too_large");
        }
        let len = bytes.len() as u64;
        if len > self.config.image_storage_limit_bytes {
            return Err("image_exceeds_group_limit");
        }
        let id = self.next_id;
        let next_id = self.next_id.checked_add(1).ok_or("image_id_exhausted")?;
        while self
            .total_bytes
            .checked_add(len)
            .is_none_or(|total| total > self.config.image_storage_limit_bytes)
            || self.entries.len() >= MAX_STORED_IMAGES
        {
            if !self.config.evict_lru {
                return Err("image_store_full");
            }
            if let Some(old) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(old.bytes.len() as u64);
                self.evicted_count = self.evicted_count.saturating_add(1);
            } else {
                break;
            }
        }
        self.next_id = next_id;
        self.total_bytes = self
            .total_bytes
            .checked_add(len)
            .ok_or("image_exceeds_group_limit")?;
        self.entries.push_back(StoredImage {
            id,
            protocol,
            bytes,
        });
        Ok(id)
    }

    /// Returns current stored bytes.
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Returns number of active cached images.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the store holds no images.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_exhaustion_fails_without_evicting_existing_images() -> Result<(), &'static str> {
        let mut store = InlineImageStore::new(ImageStorageConfig {
            image_storage_limit_bytes: 16,
            allow_osc1337_fallback: false,
            evict_lru: true,
        });
        let _ = store.insert(InlineImageProtocol::KittyGraphics, vec![1u8; 10])?;
        store.next_id = u64::MAX;

        assert_eq!(
            store.insert(InlineImageProtocol::KittyGraphics, vec![2u8; 10]),
            Err("image_id_exhausted")
        );
        assert_eq!(store.len(), 1);
        assert_eq!(store.total_bytes(), 10);
        assert_eq!(store.evicted_count, 0);
        Ok(())
    }
}
