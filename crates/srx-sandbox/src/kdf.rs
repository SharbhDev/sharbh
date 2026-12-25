//! Bounded zeroized `Argon2id` key derivation helper (`>= 64 MiB`, `max_concurrent_kdf = 2`).

use crate::{MIN_KDF_MEMORY_KIB, SandboxError};
use argon2::{Algorithm, Argon2, Params, Version};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

/// Minimum `Argon2id` iteration count.
pub const MIN_KDF_ITERATIONS: u32 = 3;

/// Maximum `Argon2id` memory cost in KiB (`512 MiB`).
pub const MAX_KDF_MEMORY_KIB: u32 = 512 * 1024;

/// Pinned `Argon2id` memory cost for optional Recovery Kit passphrase export (`64 MiB`).
///
/// With `MAX_CONCURRENT_KDF = 2`, peak memory stays at or below `128 MiB`.
pub const RECOVERY_KDF_MEMORY_KIB: u32 = 65_536;

/// Maximum `Argon2id` iteration count.
pub const MAX_KDF_ITERATIONS: u32 = 16;

/// Minimum `Argon2id` parallelism lane count.
pub const MIN_KDF_PARALLELISM: u32 = 1;

/// Maximum `Argon2id` parallelism lane count.
pub const MAX_KDF_PARALLELISM: u32 = 8;

/// Maximum concurrent in-flight KDF derivations (`<= 128 MiB` peak at `64 MiB` each).
pub const MAX_CONCURRENT_KDF: usize = 2;

/// Maximum queued unlock calls before fast-failing with `KdfQueueFull`.
pub const MAX_KDF_QUEUE: usize = 16;

/// Maximum passphrase byte length accepted by `Argon2id` key derivation (`4 KiB`).
pub const MAX_KDF_PASSPHRASE_BYTES: usize = 4_096;

/// Concurrency-capped `Argon2id` key deriver executed outside `srxd`.
pub struct BoundedArgon2id {
    permits: Arc<Semaphore>,
    waiting: Arc<AtomicUsize>,
}

impl Default for BoundedArgon2id {
    fn default() -> Self {
        Self::new()
    }
}

struct WaitGuard<'a>(&'a AtomicUsize);

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl BoundedArgon2id {
    /// Creates a new limiter with `MAX_CONCURRENT_KDF` active slots.
    pub fn new() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_KDF)),
            waiting: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Validates KDF cost floors and upper caps without running the derivation.
    pub fn validate_params(
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<(), SandboxError> {
        if memory_kib < MIN_KDF_MEMORY_KIB {
            return Err(SandboxError::KdfMemoryCapViolation {
                requested_kib: memory_kib,
                min_kib: MIN_KDF_MEMORY_KIB,
            });
        }
        if memory_kib > MAX_KDF_MEMORY_KIB {
            return Err(SandboxError::HelperSpawnFailed(format!(
                "Argon2id memory_kib ({memory_kib}) exceeds maximum cap ({MAX_KDF_MEMORY_KIB})"
            )));
        }
        if !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&iterations) {
            return Err(SandboxError::HelperSpawnFailed(format!(
                "Argon2id iterations ({iterations}) outside allowed range {MIN_KDF_ITERATIONS}..={MAX_KDF_ITERATIONS}"
            )));
        }
        if !(MIN_KDF_PARALLELISM..=MAX_KDF_PARALLELISM).contains(&parallelism) {
            return Err(SandboxError::HelperSpawnFailed(format!(
                "Argon2id parallelism ({parallelism}) outside allowed range {MIN_KDF_PARALLELISM}..={MAX_KDF_PARALLELISM}"
            )));
        }
        Ok(())
    }

    /// Derives a 32-byte key from a zeroizing passphrase buffer within the queue cap.
    pub async fn derive(
        &self,
        passphrase: Zeroizing<Vec<u8>>,
        salt: [u8; 32],
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<Zeroizing<[u8; 32]>, SandboxError> {
        Self::validate_params(memory_kib, iterations, parallelism)?;
        if passphrase.is_empty() || passphrase.len() > MAX_KDF_PASSPHRASE_BYTES || salt == [0u8; 32]
        {
            return Err(SandboxError::HelperSpawnFailed(
                "Argon2id passphrase must be 1..=4096 bytes and salt must be non-zero".to_owned(),
            ));
        }

        let queued = self.waiting.fetch_add(1, Ordering::AcqRel);
        let wait_guard = WaitGuard(&self.waiting);
        if queued >= MAX_KDF_QUEUE {
            return Err(SandboxError::KdfQueueFull);
        }

        let permit_res = self.permits.clone().acquire_owned().await;
        drop(wait_guard);
        let _permit = permit_res
            .map_err(|_| SandboxError::HelperSpawnFailed("KDF semaphore closed".into()))?;

        tokio::task::spawn_blocking(move || {
            derive_sync(&passphrase, &salt, memory_kib, iterations, parallelism)
        })
        .await
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("KDF join error: {e}")))?
    }
}

/// Runs one synchronous zeroized `Argon2id` derivation.
pub fn derive_sync(
    passphrase: &[u8],
    salt: &[u8; 32],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Zeroizing<[u8; 32]>, SandboxError> {
    BoundedArgon2id::validate_params(memory_kib, iterations, parallelism)?;
    if passphrase.is_empty() || passphrase.len() > MAX_KDF_PASSPHRASE_BYTES || *salt == [0u8; 32] {
        return Err(SandboxError::HelperSpawnFailed(
            "Argon2id passphrase must be 1..=4096 bytes and salt must be non-zero".to_owned(),
        ));
    }
    let params = Params::new(memory_kib, iterations, parallelism, Some(32))
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("invalid Argon2 params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("Argon2id failed: {e}")))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_sync_rejects_oversized_passphrase_before_kdf() {
        let huge = vec![b'a'; MAX_KDF_PASSPHRASE_BYTES + 1];
        let res = derive_sync(
            &huge,
            &[0x11u8; 32],
            RECOVERY_KDF_MEMORY_KIB,
            MIN_KDF_ITERATIONS,
            MIN_KDF_PARALLELISM,
        );
        assert!(res.is_err());
    }
}
