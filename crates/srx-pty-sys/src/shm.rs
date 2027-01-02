//! Double-buffered frame slots with bounded, owned copies.
//!
//! Memory slots use atomic bytes and a single publisher at a time. Unix files use
//! positional I/O so a concurrent truncation cannot fault a mapped page.

use crate::PtySysError;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

/// Canonical magic word stored at offset 0 of a [`DirectSurfaceSlot`] header (`"SRXS"` LE).
pub const SHM_MAGIC: u32 = u32::from_le_bytes(*b"SRXS");
/// Format version for [`DirectSurfaceSlot`] headers.
pub const SHM_VERSION: u32 = 1;
/// Fixed header size in bytes (aligned to 8 bytes).
pub const SHM_HEADER_BYTES: usize = 64;
/// Maximum payload bytes accepted for one slot (`32 MiB`).
pub const MAX_SHM_SLOT_BYTES: usize = 32 * 1024 * 1024;
/// Maximum seqlock retry attempts before returning contention error.
pub const MAX_SEQLOCK_RETRIES: usize = 8;

const OFF_MAGIC: usize = 0;
const OFF_VERSION: usize = 4;
const OFF_ACTIVE_SLOT: usize = 8;
const OFF_SLOT_CAPACITY: usize = 12;
const OFF_SLOT0_GEN: usize = 16;
const OFF_SLOT1_GEN: usize = 24;
const OFF_SLOT0_LEN: usize = 32;
const OFF_SLOT1_LEN: usize = 36;

/// Reusable owned frame buffer filled by [`DirectSurfaceSlot::copy_frame_into`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameBuf {
    data: Vec<u8>,
    max_bytes: usize,
    generation: u64,
}

impl FrameBuf {
    /// Creates an empty owned frame buffer capped at `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            data: Vec::new(),
            max_bytes,
            generation: 0,
        }
    }

    /// Returns the copied frame bytes from the last successful read.
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Returns the even seqlock generation counter of the last successful read.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Clears the copied bytes and resets generation to zero.
    pub fn clear(&mut self) {
        self.data.clear();
        self.generation = 0;
    }
}

struct InMemoryBacking {
    publisher: std::sync::Mutex<()>,
    active_slot: AtomicU32,
    slot_capacity: usize,
    slot_gens: [AtomicU64; 2],
    slot_lens: [AtomicU32; 2],
    slots: [Box<[AtomicU8]>; 2],
}

impl InMemoryBacking {
    fn new(slot_capacity: usize) -> Result<Self, PtySysError> {
        validate_slot_capacity(slot_capacity)?;
        let make_slot = || -> Box<[AtomicU8]> {
            let mut v = Vec::with_capacity(slot_capacity);
            v.resize_with(slot_capacity, || AtomicU8::new(0));
            v.into_boxed_slice()
        };
        Ok(Self {
            publisher: std::sync::Mutex::new(()),
            active_slot: AtomicU32::new(0),
            slot_capacity,
            slot_gens: [AtomicU64::new(0), AtomicU64::new(0)],
            slot_lens: [AtomicU32::new(0), AtomicU32::new(0)],
            slots: [make_slot(), make_slot()],
        })
    }

    fn publish(&self, frame_bytes: &[u8]) -> Result<u64, PtySysError> {
        if frame_bytes.len() > self.slot_capacity {
            return Err(PtySysError::Io(format!(
                "frame size {} exceeds SHM slot capacity {}",
                frame_bytes.len(),
                self.slot_capacity
            )));
        }
        let _publisher = self
            .publisher
            .lock()
            .map_err(|_| PtySysError::Io("SHM publisher lock failed".into()))?;
        let next_idx = usize::from(self.active_slot.load(Ordering::Acquire) == 0);
        let gen_atom = &self.slot_gens[next_idx];
        let odd = gen_atom.load(Ordering::Acquire).wrapping_add(1) | 1;
        gen_atom.store(odd, Ordering::Relaxed);
        // A reader that sees a reused byte must also observe the new generation.
        std::sync::atomic::fence(Ordering::Release);
        let slot = &self.slots[next_idx];
        for (dst, &byte) in slot.iter().zip(frame_bytes.iter()) {
            dst.store(byte, Ordering::Relaxed);
        }
        let len_u32 = u32::try_from(frame_bytes.len())
            .map_err(|_| PtySysError::Io("frame length exceeds u32".to_owned()))?;
        self.slot_lens[next_idx].store(len_u32, Ordering::Release);
        let even = odd.wrapping_add(1);
        gen_atom.store(even, Ordering::Release);
        self.active_slot.store(next_idx as u32, Ordering::Release);
        Ok(even)
    }

    fn copy_into(&self, dst: &mut FrameBuf) -> Result<u64, PtySysError> {
        for _ in 0..MAX_SEQLOCK_RETRIES {
            let idx = (self.active_slot.load(Ordering::Acquire) & 1) as usize;
            let gen_atom = &self.slot_gens[idx];
            let g1 = gen_atom.load(Ordering::Acquire);
            if g1 & 1 != 0 {
                continue;
            }
            let len = self.slot_lens[idx].load(Ordering::Acquire) as usize;
            if len > self.slot_capacity {
                return Err(PtySysError::Io(
                    "SHM slot length exceeds capacity".to_owned(),
                ));
            }
            if len > dst.max_bytes {
                return Err(PtySysError::Io(format!(
                    "SHM frame length {len} exceeds FrameBuf cap {}",
                    dst.max_bytes
                )));
            }
            dst.data.resize(len, 0);
            let slot = &self.slots[idx];
            for (out, src) in dst.data.iter_mut().zip(slot.iter().take(len)) {
                *out = src.load(Ordering::Relaxed);
            }
            std::sync::atomic::fence(Ordering::Acquire);
            let g2 = gen_atom.load(Ordering::Relaxed);
            if g1 == g2 && (g2 & 1 == 0) {
                dst.generation = g2;
                return Ok(g2);
            }
        }
        dst.data.clear();
        Err(PtySysError::Io(
            "SHM seqlock retry budget exceeded".to_owned(),
        ))
    }
}

#[cfg(unix)]
mod unix_file {
    use super::*;
    use std::fs::{File, TryLockError};
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileExt, MetadataExt};
    use std::sync::Mutex;

    // Duplicated handles can share one OS lock. Serialize local access to the
    // same inode before the file lock. A fixed table bounds the lock storage.
    static LOCAL: [Mutex<()>; 64] = [const { Mutex::new(()) }; 64];

    fn io_error(error: io::Error) -> PtySysError {
        PtySysError::Io(error.to_string())
    }

    struct FileLock<'a>(&'a File);

    impl Drop for FileLock<'_> {
        fn drop(&mut self) {
            let _ = self.0.unlock();
        }
    }

    pub struct FileBacking {
        slot_capacity: usize,
        region_len: u64,
        writable: bool,
        file: File,
        local: &'static Mutex<()>,
    }

    impl FileBacking {
        pub fn open(file: File, slot_capacity: usize, writable: bool) -> Result<Self, PtySysError> {
            let region_len = total_region_bytes(slot_capacity)? as u64;
            let meta = file.metadata().map_err(io_error)?;
            if !meta.is_file() {
                return Err(PtySysError::SymlinkRejected(
                    "SHM requires a regular file".into(),
                ));
            }
            let local = &LOCAL[((meta.dev() ^ meta.ino()) as usize) % LOCAL.len()];
            let backing = Self {
                slot_capacity,
                region_len,
                writable,
                file,
                local,
            };
            backing.with_lock(writable, || {
                let mut header = [0; SHM_HEADER_BYTES];
                backing
                    .file
                    .read_exact_at(&mut header, 0)
                    .map_err(io_error)?;
                if writable && header.iter().all(|&b| b == 0) {
                    header[OFF_MAGIC..OFF_MAGIC + 4].copy_from_slice(&SHM_MAGIC.to_ne_bytes());
                    header[OFF_VERSION..OFF_VERSION + 4]
                        .copy_from_slice(&SHM_VERSION.to_ne_bytes());
                    header[OFF_SLOT_CAPACITY..OFF_SLOT_CAPACITY + 4]
                        .copy_from_slice(&(slot_capacity as u32).to_ne_bytes());
                    backing.file.write_all_at(&header, 0).map_err(io_error)?;
                }
                backing.header()?;
                Ok(())
            })?;
            Ok(backing)
        }

        fn verify_len(&self) -> Result<(), PtySysError> {
            if self.file.metadata().map_err(io_error)?.len() < self.region_len {
                return Err(PtySysError::Io("SHM file is too short".into()));
            }
            Ok(())
        }

        fn with_lock<T>(
            &self,
            exclusive: bool,
            operation: impl FnOnce() -> Result<T, PtySysError>,
        ) -> Result<T, PtySysError> {
            let _local = self
                .local
                .lock()
                .map_err(|_| PtySysError::Io("SHM local lock failed".into()))?;
            for _ in 0..MAX_SEQLOCK_RETRIES {
                let attempt = if exclusive {
                    self.file.try_lock()
                } else {
                    self.file.try_lock_shared()
                };
                match attempt {
                    Ok(()) => {
                        let _lock = FileLock(&self.file);
                        self.verify_len()?;
                        if exclusive {
                            // SAFETY: F_GETFL reads flags from the live descriptor.
                            #[allow(unsafe_code)]
                            let flags =
                                unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GETFL) };
                            if flags < 0 {
                                return Err(io_error(io::Error::last_os_error()));
                            }
                            // Linux pwrite can append despite the explicit offset.
                            if flags & libc::O_APPEND != 0
                                || flags & libc::O_ACCMODE != libc::O_RDWR
                            {
                                return Err(PtySysError::Io(
                                    "Use a read-write SHM file without append mode".into(),
                                ));
                            }
                        }
                        let result = operation()?;
                        self.verify_len()?;
                        return Ok(result);
                    }
                    Err(TryLockError::WouldBlock) => std::thread::yield_now(),
                    Err(TryLockError::Error(error)) => return Err(io_error(error)),
                }
            }
            Err(PtySysError::Io("SHM lock retry budget exceeded".into()))
        }

        fn header(&self) -> Result<[u8; SHM_HEADER_BYTES], PtySysError> {
            let mut bytes = [0; SHM_HEADER_BYTES];
            self.file.read_exact_at(&mut bytes, 0).map_err(io_error)?;
            if Self::word(&bytes, OFF_MAGIC) != SHM_MAGIC
                || Self::word(&bytes, OFF_VERSION) != SHM_VERSION
                || Self::word(&bytes, OFF_SLOT_CAPACITY) as usize != self.slot_capacity
                || Self::word(&bytes, OFF_ACTIVE_SLOT) > 1
            {
                return Err(PtySysError::Io("Invalid SHM header".into()));
            }
            Ok(bytes)
        }

        fn word(header: &[u8; SHM_HEADER_BYTES], offset: usize) -> u32 {
            u32::from_ne_bytes(std::array::from_fn(|i| header[offset + i]))
        }

        fn offsets(&self, idx: usize) -> (usize, usize, u64) {
            (
                [OFF_SLOT0_GEN, OFF_SLOT1_GEN][idx],
                [OFF_SLOT0_LEN, OFF_SLOT1_LEN][idx],
                (SHM_HEADER_BYTES + idx * self.slot_capacity) as u64,
            )
        }

        pub fn publish(&self, bytes: &[u8]) -> Result<u64, PtySysError> {
            if !self.writable || bytes.len() > self.slot_capacity {
                return Err(PtySysError::Io(
                    "SHM slot is read-only or the frame exceeds capacity".into(),
                ));
            }
            self.with_lock(true, || {
                let header = self.header()?;
                let idx = 1 - Self::word(&header, OFF_ACTIVE_SLOT) as usize;
                let (gen_off, len_off, data_off) = self.offsets(idx);
                let current = u64::from_ne_bytes(std::array::from_fn(|i| header[gen_off + i]));
                let odd = current.wrapping_add(1) | 1;
                let even = odd.wrapping_add(1);
                let write = |offset: usize, value: &[u8]| {
                    self.file
                        .write_all_at(value, offset as u64)
                        .map_err(io_error)
                };
                write(gen_off, &odd.to_ne_bytes())?;
                self.file.write_all_at(bytes, data_off).map_err(io_error)?;
                write(len_off, &(bytes.len() as u32).to_ne_bytes())?;
                write(gen_off, &even.to_ne_bytes())?;
                write(OFF_ACTIVE_SLOT, &(idx as u32).to_ne_bytes())?;
                Ok(even)
            })
        }

        pub fn copy_into(&self, dst: &mut FrameBuf) -> Result<u64, PtySysError> {
            let result = self.with_lock(false, || {
                let header = self.header()?;
                let idx = Self::word(&header, OFF_ACTIVE_SLOT) as usize;
                let (gen_off, len_off, data_off) = self.offsets(idx);
                let generation = u64::from_ne_bytes(std::array::from_fn(|i| header[gen_off + i]));
                let len = Self::word(&header, len_off) as usize;
                if generation & 1 != 0 || len > self.slot_capacity || len > dst.max_bytes {
                    return Err(PtySysError::Io(
                        "Invalid SHM frame generation or length".into(),
                    ));
                }
                dst.data.resize(len, 0);
                self.file
                    .read_exact_at(&mut dst.data, data_off)
                    .map_err(io_error)?;
                if self.header()? != header {
                    return Err(PtySysError::Io("SHM header changed during copy".into()));
                }
                dst.generation = generation;
                Ok(generation)
            });
            if result.is_err() {
                dst.clear();
            }
            result
        }
    }
}

enum SlotBacking {
    Memory(InMemoryBacking),
    #[cfg(unix)]
    UnixFile(unix_file::FileBacking),
}

/// Double-buffered SHM slot with owned copy-out into [`FrameBuf`].
pub struct DirectSurfaceSlot {
    slot_capacity: usize,
    backing: SlotBacking,
}

impl std::fmt::Debug for DirectSurfaceSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectSurfaceSlot")
            .field("slot_capacity", &self.slot_capacity)
            .finish()
    }
}

fn validate_slot_capacity(slot_capacity: usize) -> Result<(), PtySysError> {
    if slot_capacity == 0 || slot_capacity > MAX_SHM_SLOT_BYTES {
        return Err(PtySysError::Io(format!(
            "SHM slot capacity {slot_capacity} out of bounds (1..={MAX_SHM_SLOT_BYTES})"
        )));
    }
    Ok(())
}

/// Returns the total byte size required for a double-buffered region of `slot_capacity`.
pub fn total_region_bytes(slot_capacity: usize) -> Result<usize, PtySysError> {
    validate_slot_capacity(slot_capacity)?;
    SHM_HEADER_BYTES
        .checked_add(
            slot_capacity
                .checked_mul(2)
                .ok_or_else(|| PtySysError::Io("SHM double-buffer size overflow".to_owned()))?,
        )
        .ok_or_else(|| PtySysError::Io("SHM total region size overflow".to_owned()))
}

impl DirectSurfaceSlot {
    /// Creates an in-memory double-buffered slot using pure safe atomics (zero `unsafe`).
    pub fn new_in_memory(slot_capacity: usize) -> Result<Self, PtySysError> {
        let backing = InMemoryBacking::new(slot_capacity)?;
        Ok(Self {
            slot_capacity,
            backing: SlotBacking::Memory(backing),
        })
    }

    /// Opens a pre-sized regular Unix file as a double-buffered SHM region.
    /// Each process must open the file independently. Do not share inherited
    /// descriptors between processes or manipulate their advisory locks.
    #[cfg(unix)]
    pub fn open_unix_file(
        file: std::fs::File,
        slot_capacity: usize,
        writable: bool,
    ) -> Result<Self, PtySysError> {
        let backing = unix_file::FileBacking::open(file, slot_capacity, writable)?;
        Ok(Self {
            slot_capacity,
            backing: SlotBacking::UnixFile(backing),
        })
    }

    /// Returns the maximum payload capacity of each slot buffer.
    pub fn slot_capacity(&self) -> usize {
        self.slot_capacity
    }

    /// Publishes one frame into the inactive buffer and atomically flips `active_slot`.
    pub fn publish_frame(&self, frame_bytes: &[u8]) -> Result<u64, PtySysError> {
        match &self.backing {
            SlotBacking::Memory(mem) => mem.publish(frame_bytes),
            #[cfg(unix)]
            SlotBacking::UnixFile(mm) => mm.publish(frame_bytes),
        }
    }

    /// Copies the latest consistent frame into `dst` using bounded seqlock retries.
    pub fn copy_frame_into(&self, dst: &mut FrameBuf) -> Result<u64, PtySysError> {
        match &self.backing {
            SlotBacking::Memory(mem) => mem.copy_into(dst),
            #[cfg(unix)]
            SlotBacking::UnixFile(mm) => mm.copy_into(dst),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    #[test]
    fn in_memory_slot_roundtrips_and_enforces_bounds() -> Result<(), PtySysError> {
        assert!(DirectSurfaceSlot::new_in_memory(0).is_err());
        let slot = DirectSurfaceSlot::new_in_memory(64)?;
        let g1 = slot.publish_frame(b"hello frame 1")?;
        assert_eq!(g1 & 1, 0);
        let mut buf = FrameBuf::new(64);
        let got = slot.copy_frame_into(&mut buf)?;
        assert_eq!(got, g1);
        assert_eq!(buf.as_slice(), b"hello frame 1");

        let g2 = slot.publish_frame(b"second")?;
        assert_eq!(g2 & 1, 0);
        let got2 = slot.copy_frame_into(&mut buf)?;
        assert_eq!(got2, g2);
        assert_eq!(buf.as_slice(), b"second");

        assert!(slot.publish_frame(&[0u8; 65]).is_err());
        let mut small = FrameBuf::new(4);
        assert!(slot.copy_frame_into(&mut small).is_err());
        Ok(())
    }

    #[test]
    fn concurrent_writer_reader_sees_zero_torn_frames() -> Result<(), PtySysError> {
        let slot = Arc::new(DirectSurfaceSlot::new_in_memory(64)?);
        let _ = slot.publish_frame(&[0xAAu8; 32])?;
        let stop = Arc::new(AtomicBool::new(false));
        let writer_slot = Arc::clone(&slot);
        let writer_stop = Arc::clone(&stop);
        let writer = thread::spawn(move || {
            for i in 0u32..500 {
                let fill = if i & 1 == 0 { 0xAA } else { 0x55 };
                let _ = writer_slot.publish_frame(&[fill; 32]);
            }
            writer_stop.store(true, Ordering::Release);
        });
        let mut buf = FrameBuf::new(64);
        while !stop.load(Ordering::Acquire) {
            if slot.copy_frame_into(&mut buf).is_ok() {
                let s = buf.as_slice();
                assert_eq!(s.len(), 32);
                let first = s[0];
                assert!(first == 0xAA || first == 0x55);
                assert!(s.iter().all(|&b| b == first));
            }
        }
        let _ = writer.join();
        Ok(())
    }

    fn exercise_publishers(
        first: &DirectSurfaceSlot,
        second: &DirectSurfaceSlot,
        reader: &DirectSurfaceSlot,
    ) -> Result<(), PtySysError> {
        let start = std::sync::Barrier::new(3);
        let publish = |slot: &DirectSurfaceSlot, base: u8| {
            let mut data = vec![0; slot.slot_capacity()];
            start.wait();
            for i in 0..100 {
                data.fill(base + i);
                slot.publish_frame(&data)?;
            }
            Ok::<_, PtySysError>(())
        };
        let mut dst = FrameBuf::new(reader.slot_capacity());
        thread::scope(|scope| {
            let a = scope.spawn(|| publish(first, 1));
            let b = scope.spawn(|| publish(second, 101));
            start.wait();
            while !a.is_finished() || !b.is_finished() {
                if reader.copy_frame_into(&mut dst).is_ok() && !dst.as_slice().is_empty() {
                    let frame = dst.as_slice();
                    assert_eq!(frame.len(), reader.slot_capacity());
                    assert!(frame.iter().all(|&byte| byte == frame[0]));
                }
            }
            for writer in [a, b] {
                writer
                    .join()
                    .map_err(|_| PtySysError::Io("Publisher failed".into()))??;
            }
            Ok::<_, PtySysError>(())
        })?;
        assert_eq!(reader.copy_frame_into(&mut dst)?, 200);
        assert!(matches!(dst.as_slice()[0], 100 | 200));
        assert!(dst.as_slice().iter().all(|&b| b == dst.as_slice()[0]));
        Ok(())
    }

    #[test]
    fn in_memory_publishers_share_slot() -> Result<(), PtySysError> {
        let slot = DirectSurfaceSlot::new_in_memory(8192)?;
        exercise_publishers(&slot, &slot, &slot)
    }

    #[cfg(unix)]
    #[cfg_attr(miri, ignore = "requires Unix file locks")]
    #[test]
    fn unix_publishers_share_slot() -> Result<(), PtySysError> {
        let cap = 8192;
        let path = std::env::temp_dir().join(format!("srx-shm-writers-{}", std::process::id()));
        let io = |e: std::io::Error| PtySysError::Io(e.to_string());
        let file = std::fs::File::create_new(&path).map_err(io)?;
        file.set_len(total_region_bytes(cap)? as u64).map_err(io)?;
        let other = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(io)?;
        let reader = std::fs::File::open(&path).map_err(io)?;
        std::fs::remove_file(path).map_err(io)?;
        let clone = file.try_clone().map_err(io)?;
        let first = DirectSurfaceSlot::open_unix_file(file, cap, true)?;
        let second = DirectSurfaceSlot::open_unix_file(other, cap, true)?;
        let reader = DirectSurfaceSlot::open_unix_file(reader, cap, false)?;
        exercise_publishers(&first, &second, &reader)?;
        let mut dst = FrameBuf::new(cap);
        let g = reader.copy_frame_into(&mut dst)?;
        let last = dst.clone();
        let third = DirectSurfaceSlot::open_unix_file(clone, cap, true)?;
        assert_eq!(third.copy_frame_into(&mut dst)?, g);
        assert_eq!(dst, last);
        Ok(())
    }

    #[cfg(unix)]
    #[cfg_attr(miri, ignore = "requires Unix file locks")]
    #[test]
    fn unix_file_slot_roundtrips_and_rejects_truncation() -> Result<(), PtySysError> {
        let cap = 128;
        let region = total_region_bytes(cap)?;
        let dir = std::env::temp_dir().join(format!("srx-pty-shm-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&dir)
            .map_err(|e| PtySysError::Io(e.to_string()))?;
        file.set_len(region as u64)
            .map_err(|e| PtySysError::Io(e.to_string()))?;
        let reader_file = std::fs::OpenOptions::new()
            .read(true)
            .open(&dir)
            .map_err(|e| PtySysError::Io(e.to_string()))?;
        let writer = DirectSurfaceSlot::open_unix_file(file, cap, true)?;
        let reader = DirectSurfaceSlot::open_unix_file(reader_file, cap, false)?;
        let g = writer.publish_frame(b"mmap-seqlock-ok")?;
        let mut buf = FrameBuf::new(cap);
        assert_eq!(reader.copy_frame_into(&mut buf)?, g);
        assert_eq!(buf.as_slice(), b"mmap-seqlock-ok");

        // Truncate backing file and confirm reader fails cleanly without SIGBUS.
        let trunc = std::fs::OpenOptions::new()
            .write(true)
            .open(&dir)
            .map_err(|e| PtySysError::Io(e.to_string()))?;
        trunc
            .set_len(16)
            .map_err(|e| PtySysError::Io(e.to_string()))?;
        assert!(reader.copy_frame_into(&mut buf).is_err());
        let _ = std::fs::remove_file(&dir);
        Ok(())
    }
}
