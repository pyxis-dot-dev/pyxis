//! Best-effort OS memory locking (`mlock` / `VirtualLock`) for Pyxis's
//! 32-byte vault master key.
//!
//! Keeping these four lines of OS FFI isolated in this tiny crate allows
//! `pyxis-core`, `pyxis-cli`, and `pyxis-service` to keep
//! `unsafe_code = "forbid"`.
//!
//! Honest limits (documented in `docs/THREAT_MODEL.md`):
//! - Memory locking is best-effort: if the OS refuses `mlock`/`VirtualLock`
//!   (for example `RLIMIT_MEMLOCK == 0` in a restricted container), the key is
//!   still held in heap memory and zeroized on drop, and [`LockedKey32::is_locked`]
//!   reports `false`.
//! - `mlock` prevents OS paging to swap, but does not defend against
//!   hibernation images, cold-boot/DMA attacks, or root/admin memory reads.

#![deny(unsafe_op_in_unsafe_fn)]

use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// A heap-pinned 32-byte secret key locked into non-swappable RAM on a
/// best-effort basis and zeroized before unlocking on drop.
///
/// Storing the bytes in a `Box<[u8; 32]>` guarantees the locked virtual
/// address does not move when `LockedKey32` (or `VaultKey`) is moved between
/// structs or threads.
pub struct LockedKey32 {
    buf: Box<[u8; 32]>,
    locked: bool,
}

impl LockedKey32 {
    /// Allocates a heap slot, locks it in RAM before copying `secret`, then
    /// wipes the temporary `Zeroizing` input.
    pub fn new(mut secret: Zeroizing<[u8; 32]>) -> Self {
        let mut buf = Box::new([0u8; 32]);
        let locked = lock_region(buf.as_mut_ptr(), buf.len());
        buf.copy_from_slice(&*secret);
        secret.zeroize();
        Self { buf, locked }
    }

    /// The raw 32-byte key.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.buf
    }

    /// `true` if the OS accepted `mlock` (Unix) or `VirtualLock` (Windows).
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Allocates an independent locked copy of the same key.
    pub fn duplicate(&self) -> Self {
        Self::new(Zeroizing::new(*self.buf))
    }
}

impl Drop for LockedKey32 {
    fn drop(&mut self) {
        // Always wipe the secret bytes while the page is still pinned.
        self.buf.zeroize();
        if self.locked {
            unlock_region(self.buf.as_mut_ptr(), self.buf.len());
        }
    }
}

impl fmt::Debug for LockedKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedKey32")
            .field("locked", &self.locked)
            .finish_non_exhaustive()
    }
}

#[cfg(unix)]
fn lock_region(ptr: *mut u8, len: usize) -> bool {
    // SAFETY: `ptr` points to a valid, live heap allocation of `len` bytes
    // owned by `LockedKey32::buf`. `mlock` does not dereference Rust aliases
    // or mutate memory; it only pins the containing OS page(s).
    unsafe { libc::mlock(ptr.cast::<libc::c_void>(), len) == 0 }
}

#[cfg(unix)]
fn unlock_region(ptr: *mut u8, len: usize) {
    // SAFETY: `ptr` and `len` match the live `Box<[u8; 32]>` allocation that
    // was previously locked by `lock_region` before `buf` is freed.
    unsafe {
        let _ = libc::munlock(ptr.cast::<libc::c_void>(), len);
    }
}

#[cfg(windows)]
fn lock_region(ptr: *mut u8, len: usize) -> bool {
    // SAFETY: `ptr` points to a valid, live heap allocation of `len` bytes
    // owned by `LockedKey32::buf`. `VirtualLock` pins the containing page(s).
    unsafe {
        windows_sys::Win32::System::Memory::VirtualLock(ptr.cast::<core::ffi::c_void>(), len) != 0
    }
}

#[cfg(windows)]
fn unlock_region(ptr: *mut u8, len: usize) {
    // SAFETY: `ptr` and `len` match the live `Box<[u8; 32]>` allocation that
    // was previously locked by `lock_region` before `buf` is freed.
    unsafe {
        let _ =
            windows_sys::Win32::System::Memory::VirtualUnlock(ptr.cast::<core::ffi::c_void>(), len);
    }
}

#[cfg(not(any(unix, windows)))]
fn lock_region(_ptr: *mut u8, _len: usize) -> bool {
    false
}

#[cfg(not(any(unix, windows)))]
fn unlock_region(_ptr: *mut u8, _len: usize) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_duplicate_and_non_leaking_debug() {
        let key = LockedKey32::new(Zeroizing::new([0xA5u8; 32]));
        assert_eq!(key.as_bytes(), &[0xA5u8; 32]);

        let dup = key.duplicate();
        assert_eq!(dup.as_bytes(), &[0xA5u8; 32]);
        assert_ne!(
            key.as_bytes().as_ptr(),
            dup.as_bytes().as_ptr(),
            "duplicate must own an independent locked allocation"
        );

        let dbg = format!("{key:?}");
        assert!(dbg.contains("LockedKey32"));
        assert!(!dbg.contains("165"), "Debug must never print key bytes");
        assert!(!dbg.contains("a5"), "Debug must never print key bytes");
    }

    #[test]
    fn move_preserves_pinned_heap_address() {
        let key = LockedKey32::new(Zeroizing::new([0x3Cu8; 32]));
        let addr_before = key.as_bytes().as_ptr() as usize;
        let moved = key;
        let addr_after = moved.as_bytes().as_ptr() as usize;
        assert_eq!(addr_before, addr_after);
        assert_eq!(moved.as_bytes(), &[0x3Cu8; 32]);
    }
}
