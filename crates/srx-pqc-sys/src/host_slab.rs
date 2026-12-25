//! Non-LTO `mlock`-pinned `HostOsSlab` secret vault (`G17.3`, `SN-INV-01`, `ADR-0010`).

use core::fmt;
use core::ptr;

/// Maximum slot count allowed inside one `HostOsSlab` instance.
pub const HOST_SLAB_MAX_SLOTS: usize = 64;

/// Fixed byte capacity per slab slot (fits `ML-KEM-768` `2,400 B` and `ML-DSA-65` `4,032 B` keys).
pub const HOST_SLAB_SLOT_BYTES: usize = 4096;

/// Affine, ABA-safe `(index, generation)` handle into a [`HostOsSlab`].
///
/// Intentionally omits `Clone`, `Copy`, `Serialize`, and plaintext `Debug`.
#[repr(transparent)]
#[derive(PartialEq, Eq)]
pub struct SecretHandle(u64);

impl SecretHandle {
    /// Packs a slot index and non-zero generation into an opaque handle.
    pub const fn from_parts(index: u32, generation: u32) -> Self {
        Self(((index as u64) << 32) | (generation as u64))
    }

    /// Returns the raw `(index << 32) | generation` integer for C-ABI transport.
    pub const fn to_raw(&self) -> u64 {
        self.0
    }

    /// Reconstructs a handle from its raw integer representation.
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the slab slot index.
    pub const fn index(&self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// Returns the slot generation counter.
    pub const fn generation(&self) -> u32 {
        (self.0 & 0xffff_ffff) as u32
    }
}

impl fmt::Debug for SecretHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretHandle([REDACTED])")
    }
}

/// Fail-closed error variants returned by [`HostOsSlab`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostSlabError {
    InvalidSlotCount,
    InvalidSecretLength,
    MmapFailed(i32),
    MlockFailed(i32),
    SlabFull,
    StaleOrRevokedHandle,
    ResidualNonZeroByte(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotState {
    Free,
    Live { task_id: u32, len: usize },
    Revoked { task_id: u32, len: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SlotMeta {
    generation: u32,
    state: SlotState,
}

/// Non-LTO `mlock`-pinned secret memory slab with core-dump exclusion and task reaper.
pub struct HostOsSlab {
    base: *mut u8,
    total_bytes: usize,
    slots: Vec<SlotMeta>,
    locked: bool,
    next_generation: u32,
}

impl HostOsSlab {
    /// Allocates and pins `slot_count` fixed `4,096 B` slots, failing closed if `mlock` fails.
    pub fn new(slot_count: usize) -> Result<Self, HostSlabError> {
        Self::new_internal(slot_count, None)
    }

    /// Allocates and deterministically simulates an `mlock` failure to verify fail-closed cleanup.
    pub fn new_with_simulated_mlock_failure(
        slot_count: usize,
        errno: i32,
    ) -> Result<Self, HostSlabError> {
        Self::new_internal(slot_count, Some(errno))
    }

    #[cfg(unix)]
    #[allow(unsafe_code)]
    fn new_internal(
        slot_count: usize,
        simulated_mlock_errno: Option<i32>,
    ) -> Result<Self, HostSlabError> {
        if slot_count == 0 || slot_count > HOST_SLAB_MAX_SLOTS {
            return Err(HostSlabError::InvalidSlotCount);
        }
        let total_bytes = slot_count
            .checked_mul(HOST_SLAB_SLOT_BYTES)
            .ok_or(HostSlabError::InvalidSlotCount)?;

        // SAFETY: `total_bytes > 0` and `MAP_PRIVATE | MAP_ANON` requests fresh zeroed pages.
        let mapped = unsafe {
            libc::mmap(
                ptr::null_mut(),
                total_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
            return Err(HostSlabError::MmapFailed(err));
        }

        harden_core_dumps(mapped, total_bytes);

        if let Some(code) = simulated_mlock_errno {
            // SAFETY: `mapped` came from `mmap` with length `total_bytes`.
            unsafe {
                let _ = libc::munmap(mapped, total_bytes);
            }
            return Err(HostSlabError::MlockFailed(code));
        }

        // SAFETY: `mapped` is valid writable memory of length `total_bytes`.
        let rc = unsafe { libc::mlock(mapped, total_bytes) };
        if rc != 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
            // SAFETY: `mapped` came from `mmap` with length `total_bytes`.
            unsafe {
                let _ = libc::munmap(mapped, total_bytes);
            }
            return Err(HostSlabError::MlockFailed(err));
        }

        Ok(Self {
            base: mapped.cast::<u8>(),
            total_bytes,
            slots: vec![
                SlotMeta {
                    generation: 0,
                    state: SlotState::Free,
                };
                slot_count
            ],
            locked: true,
            next_generation: 1,
        })
    }

    #[cfg(not(unix))]
    fn new_internal(
        slot_count: usize,
        simulated_mlock_errno: Option<i32>,
    ) -> Result<Self, HostSlabError> {
        if slot_count == 0 || slot_count > HOST_SLAB_MAX_SLOTS {
            return Err(HostSlabError::InvalidSlotCount);
        }
        if let Some(code) = simulated_mlock_errno {
            return Err(HostSlabError::MlockFailed(code));
        }
        let total_bytes = slot_count
            .checked_mul(HOST_SLAB_SLOT_BYTES)
            .ok_or(HostSlabError::InvalidSlotCount)?;
        let mut backing = vec![0u8; total_bytes].into_boxed_slice();
        let base = backing.as_mut_ptr();
        let _leaked = Box::into_raw(backing);
        Ok(Self {
            base,
            total_bytes,
            slots: vec![
                SlotMeta {
                    generation: 0,
                    state: SlotState::Free,
                };
                slot_count
            ],
            locked: false,
            next_generation: 1,
        })
    }

    /// Returns the total slot capacity.
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Returns the count of currently live slots.
    pub fn live_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s.state, SlotState::Live { .. }))
            .count()
    }

    /// Returns the count of quarantined `Revoked` slots awaiting terminal zeroization.
    pub fn revoked_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s.state, SlotState::Revoked { .. }))
            .count()
    }

    /// Returns `true` when backing pages are pinned via `mlock`.
    pub fn is_mlocked(&self) -> bool {
        self.locked
    }

    /// Stores `secret` into a free pinned slot owned by `task_id` and returns an affine handle.
    #[allow(unsafe_code)]
    pub fn alloc_secret(
        &mut self,
        task_id: u32,
        secret: &[u8],
    ) -> Result<SecretHandle, HostSlabError> {
        if self.base.is_null() {
            return Err(HostSlabError::StaleOrRevokedHandle);
        }
        if secret.is_empty() || secret.len() > HOST_SLAB_SLOT_BYTES {
            return Err(HostSlabError::InvalidSecretLength);
        }
        let Some(idx) = self
            .slots
            .iter()
            .position(|slot| matches!(slot.state, SlotState::Free))
        else {
            return Err(HostSlabError::SlabFull);
        };
        let idx_u32 = u32::try_from(idx).map_err(|_| HostSlabError::SlabFull)?;
        let prev_gen = self.slots[idx].generation;
        let mut generation = self.bump_generation();
        if generation == prev_gen {
            generation = self.bump_generation();
        }
        let slot_ptr = self.slot_ptr_mut(idx);
        // SAFETY: `idx < self.slots.len()` and `secret.len() <= HOST_SLAB_SLOT_BYTES`.
        unsafe {
            crate::srx_pqc_zeroize(slot_ptr, HOST_SLAB_SLOT_BYTES);
            ptr::copy_nonoverlapping(secret.as_ptr(), slot_ptr, secret.len());
        }
        self.slots[idx] = SlotMeta {
            generation,
            state: SlotState::Live {
                task_id,
                len: secret.len(),
            },
        };
        Ok(SecretHandle::from_parts(idx_u32, generation))
    }

    /// Borrows the secret bytes of a live handle inside a closure without copying them out.
    #[allow(unsafe_code)]
    pub fn with_secret<F, R>(&self, handle: &SecretHandle, f: F) -> Result<R, HostSlabError>
    where
        F: FnOnce(&[u8]) -> R,
    {
        if self.base.is_null() {
            return Err(HostSlabError::StaleOrRevokedHandle);
        }
        let idx = handle.index() as usize;
        let meta = self
            .slots
            .get(idx)
            .ok_or(HostSlabError::StaleOrRevokedHandle)?;
        let SlotState::Live { len, .. } = meta.state else {
            return Err(HostSlabError::StaleOrRevokedHandle);
        };
        if meta.generation != handle.generation() || handle.generation() == 0 {
            return Err(HostSlabError::StaleOrRevokedHandle);
        }
        if len == 0 || len > HOST_SLAB_SLOT_BYTES {
            return Err(HostSlabError::InvalidSecretLength);
        }
        // SAFETY: `idx < self.slots.len()` and `len <= HOST_SLAB_SLOT_BYTES`.
        let slice = unsafe { core::slice::from_raw_parts(self.slot_ptr(idx), len) };
        Ok(f(slice))
    }

    /// Compares a live slot against `probe` in constant time using `srx_pqc_ct_eq`.
    #[allow(unsafe_code)]
    pub fn ct_eq_raw(&self, raw_handle: u64, probe: &[u8]) -> bool {
        if self.base.is_null() || probe.is_empty() || probe.len() > HOST_SLAB_SLOT_BYTES {
            return false;
        }
        let handle = SecretHandle::from_raw(raw_handle);
        let idx = handle.index() as usize;
        let Some(meta) = self.slots.get(idx) else {
            return false;
        };
        let SlotState::Live { len, .. } = meta.state else {
            return false;
        };
        if meta.generation != handle.generation() || handle.generation() == 0 || len != probe.len()
        {
            return false;
        }
        // SAFETY: Both pointers are valid readable buffers of length `len`.
        unsafe { crate::srx_pqc_ct_eq(self.slot_ptr(idx), probe.as_ptr(), len) == 1 }
    }

    /// Consumes an affine `SecretHandle` and moves its slot to `Revoked` quarantine.
    pub fn revoke(&mut self, handle: SecretHandle) -> Result<u64, HostSlabError> {
        if self.base.is_null() {
            return Err(HostSlabError::StaleOrRevokedHandle);
        }
        let idx = handle.index() as usize;
        let raw = handle.to_raw();
        let meta = self
            .slots
            .get_mut(idx)
            .ok_or(HostSlabError::StaleOrRevokedHandle)?;
        let SlotState::Live { task_id, len } = meta.state else {
            return Err(HostSlabError::StaleOrRevokedHandle);
        };
        if meta.generation != handle.generation() || handle.generation() == 0 {
            return Err(HostSlabError::StaleOrRevokedHandle);
        }
        meta.state = SlotState::Revoked { task_id, len };
        Ok(raw)
    }

    /// Zeroizes a quarantined `Revoked` slot after terminal completion and verifies zero bytes.
    pub fn finish_drain_and_zeroize(&mut self, raw_handle: u64) -> Result<usize, HostSlabError> {
        if self.base.is_null() {
            return Err(HostSlabError::StaleOrRevokedHandle);
        }
        let handle = SecretHandle::from_raw(raw_handle);
        let idx = handle.index() as usize;
        let meta = self
            .slots
            .get(idx)
            .ok_or(HostSlabError::StaleOrRevokedHandle)?;
        if !matches!(meta.state, SlotState::Revoked { .. })
            || meta.generation != handle.generation()
            || handle.generation() == 0
        {
            return Err(HostSlabError::StaleOrRevokedHandle);
        }
        self.wipe_and_free_slot(idx)?;
        Ok(HOST_SLAB_SLOT_BYTES)
    }

    /// Revokes and immediately wipes a `Live` or `Revoked` slot identified by `raw_handle`.
    pub fn revoke_and_zeroize_raw(&mut self, raw_handle: u64) -> Result<usize, HostSlabError> {
        if self.base.is_null() {
            return Err(HostSlabError::StaleOrRevokedHandle);
        }
        let handle = SecretHandle::from_raw(raw_handle);
        let idx = handle.index() as usize;
        let meta = self
            .slots
            .get(idx)
            .ok_or(HostSlabError::StaleOrRevokedHandle)?;
        if matches!(meta.state, SlotState::Free)
            || meta.generation != handle.generation()
            || handle.generation() == 0
        {
            return Err(HostSlabError::StaleOrRevokedHandle);
        }
        self.wipe_and_free_slot(idx)?;
        Ok(HOST_SLAB_SLOT_BYTES)
    }

    /// Task-scoped trap/OOM reaper: wipes and frees every slot owned by `task_id`.
    pub fn reap_task(&mut self, task_id: u32) -> Result<usize, HostSlabError> {
        if self.base.is_null() {
            return Err(HostSlabError::StaleOrRevokedHandle);
        }
        let mut reaped = 0usize;
        let mut first_err: Option<HostSlabError> = None;
        for idx in 0..self.slots.len() {
            let owned = match self.slots[idx].state {
                SlotState::Live { task_id: owner, .. }
                | SlotState::Revoked { task_id: owner, .. } => owner == task_id,
                SlotState::Free => false,
            };
            if owned {
                match self.wipe_and_free_slot(idx) {
                    Ok(()) => reaped += 1,
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(reaped)
    }

    /// Reads every byte of slot `idx` via `read_volatile` and confirms zero residual bytes.
    #[allow(unsafe_code)]
    pub fn assert_slot_zeroed_volatile(&self, idx: usize) -> Result<(), HostSlabError> {
        if self.base.is_null() || idx >= self.slots.len() {
            return Err(HostSlabError::StaleOrRevokedHandle);
        }
        let slot_ptr = self.slot_ptr(idx);
        for offset in 0..HOST_SLAB_SLOT_BYTES {
            // SAFETY: `idx < self.slots.len()` and `offset < HOST_SLAB_SLOT_BYTES`.
            let byte = unsafe { ptr::read_volatile(slot_ptr.add(offset)) };
            if byte != 0u8 {
                return Err(HostSlabError::ResidualNonZeroByte(offset));
            }
        }
        Ok(())
    }

    fn bump_generation(&mut self) -> u32 {
        let current = self.next_generation;
        let next = current.wrapping_add(1);
        self.next_generation = if next == 0 { 1 } else { next };
        current
    }

    #[allow(unsafe_code)]
    fn slot_ptr(&self, idx: usize) -> *const u8 {
        // SAFETY: Callers validate `idx < self.slots.len()`.
        unsafe { self.base.add(idx * HOST_SLAB_SLOT_BYTES) }
    }

    #[allow(unsafe_code)]
    fn slot_ptr_mut(&mut self, idx: usize) -> *mut u8 {
        // SAFETY: Callers validate `idx < self.slots.len()`.
        unsafe { self.base.add(idx * HOST_SLAB_SLOT_BYTES) }
    }

    #[allow(unsafe_code)]
    fn wipe_and_free_slot(&mut self, idx: usize) -> Result<(), HostSlabError> {
        if let SlotState::Live { task_id, len } = self.slots[idx].state {
            self.slots[idx].state = SlotState::Revoked { task_id, len };
        }
        let slot_ptr = self.slot_ptr_mut(idx);
        // SAFETY: `idx < self.slots.len()` and slot size is `HOST_SLAB_SLOT_BYTES`.
        unsafe {
            crate::srx_pqc_zeroize(slot_ptr, HOST_SLAB_SLOT_BYTES);
        }
        self.assert_slot_zeroed_volatile(idx)?;
        self.slots[idx].state = SlotState::Free;
        Ok(())
    }
}

impl Drop for HostOsSlab {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.base.is_null() || self.total_bytes == 0 {
            return;
        }
        // SAFETY: `self.base` is valid writable memory of length `self.total_bytes`.
        unsafe {
            crate::srx_pqc_zeroize(self.base, self.total_bytes);
        }
        #[cfg(unix)]
        // SAFETY: `self.base` was allocated with `mmap(..., self.total_bytes, ...)` and locked.
        unsafe {
            if self.locked {
                let _ = libc::munlock(self.base.cast(), self.total_bytes);
            }
            let _ = libc::munmap(self.base.cast(), self.total_bytes);
        }
        #[cfg(not(unix))]
        // SAFETY: Reconstructs the boxed slice leaked in non-unix `new_internal`.
        unsafe {
            let slice = core::ptr::slice_from_raw_parts_mut(self.base, self.total_bytes);
            let _ = Box::from_raw(slice);
        }
        self.base = ptr::null_mut();
        self.total_bytes = 0;
        self.locked = false;
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn harden_core_dumps(mapped: *mut libc::c_void, total_bytes: usize) {
    // SAFETY: `mapped` is valid memory of length `total_bytes`; best-effort hardening.
    unsafe {
        let _ = libc::madvise(mapped, total_bytes, libc::MADV_DONTDUMP);
        let _ = libc::madvise(mapped, total_bytes, libc::MADV_WIPEONFORK);
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn harden_core_dumps(_mapped: *mut libc::c_void, _total_bytes: usize) {
    // SAFETY: Lowers soft `RLIMIT_CORE` to 0 without raising the hard limit.
    unsafe {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_CORE, &mut rlim) == 0 && rlim.rlim_cur != 0 {
            rlim.rlim_cur = 0;
            let _ = libc::setrlimit(libc::RLIMIT_CORE, &rlim);
        }
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn harden_core_dumps(_mapped: *mut libc::c_void, _total_bytes: usize) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_base_slab_fails_closed_for_revoke_reap_and_zero_check() {
        let mut slab = HostOsSlab {
            base: ptr::null_mut(),
            total_bytes: 0,
            slots: vec![SlotMeta {
                generation: 1,
                state: SlotState::Live { task_id: 7, len: 4 },
            }],
            locked: false,
            next_generation: 2,
        };
        assert_eq!(
            slab.assert_slot_zeroed_volatile(0),
            Err(HostSlabError::StaleOrRevokedHandle)
        );
        assert_eq!(slab.reap_task(7), Err(HostSlabError::StaleOrRevokedHandle));
        assert_eq!(
            slab.revoke(SecretHandle::from_parts(0, 1)),
            Err(HostSlabError::StaleOrRevokedHandle)
        );
    }

    #[test]
    fn with_secret_rejects_out_of_range_slot_len() -> Result<(), HostSlabError> {
        let mut slab = HostOsSlab::new(1)?;
        let handle = slab.alloc_secret(1, b"abcd")?;
        slab.slots[0].state = SlotState::Live {
            task_id: 1,
            len: HOST_SLAB_SLOT_BYTES + 1,
        };
        assert_eq!(
            slab.with_secret(&handle, |_| ()),
            Err(HostSlabError::InvalidSecretLength)
        );
        Ok(())
    }
}
