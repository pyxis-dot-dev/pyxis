//! Best-effort OS memory protection for Pyxis's key material.
//!
//! Keeping the OS FFI isolated in this tiny crate allows `pyxis-core`,
//! `pyxis-cli`, and `pyxis-service` to keep `unsafe_code = "forbid"`.
//!
//! Two facilities live here, both built on exclusively owned,
//! page-aligned, kernel-zeroed OS pages — `mmap(MAP_PRIVATE |
//! MAP_ANONYMOUS)` on Unix, `VirtualAlloc` on Windows — that are
//! volatile-zeroized and handed straight back to the OS (never to an
//! allocator free-list) when dropped:
//!
//! - [`LockedKey32`]: the 32-byte vault master key on a **dedicated single
//!   page**. A dedicated page means `mlock`/`munlock` — which the OS always
//!   applies to whole pages — can never interfere with a neighbouring
//!   allocation: on a heap slab, dropping one duplicated key could unlock
//!   a still-live sibling key sharing the page.
//! - [`GuardedSlice`]: larger secret workspaces (the Argon2id KDF block
//!   array). That workspace is key-equivalent material, not scratch space:
//!   with `parallelism = 1` (all Pyxis presets) its final 1 KiB block alone
//!   regenerates the derived key via `blake2b_long`, no password guessing.
//!
//! Both apply, best-effort and platform-dependent:
//! - `MADV_DONTDUMP` (Linux/Android): keeps the pages out of core dumps
//!   and crash reports. Unlike `mlock`, `madvise` has no `RLIMIT_MEMLOCK`
//!   cap and no OOM risk.
//! - `MADV_WIPEONFORK` (Linux/Android): the kernel zeroes the pages in a
//!   forked child, so helper processes (an `ffmpeg` thumbnailer, say)
//!   never inherit key material.
//! - `mlock` / `VirtualLock` for allocations of at most
//!   [`MAX_LOCKABLE_BYTES`] only: protects the master-key page and the
//!   `Low`/`Balanced` workspaces against swap where the OS allows it,
//!   while never trying to lock a 256 MiB–1 GiB "High"/"Paranoid" KDF
//!   workspace into RAM.
//!
//! Honest limits (documented in `docs/THREAT_MODEL.md`):
//! - Every allocation is volatile-zeroized on drop on **every** path
//!   (`Ok`, `Err`, panic unwind). If the OS allocation fails, both types
//!   fall back to a `Zeroizing` heap buffer: still wiped on drop, but
//!   neither locked nor dump-excluded, and [`LockedKey32::is_locked`] /
//!   [`GuardedSlice::is_locked`] then report `false`.
//! - `mlock` prevents OS paging to swap, but does not defend against
//!   hibernation images, cold-boot/DMA attacks, or root/admin memory
//!   reads. `MADV_DONTDUMP` excludes pages from core dumps only where the
//!   kernel supports it (Linux/Android).

#![deny(unsafe_op_in_unsafe_fn)]

use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Lock at most this many bytes of large workspaces into RAM. Above this
/// (the 256 MiB–1 GiB "High"/"Paranoid" Argon2id workspaces), locking could
/// exhaust `RLIMIT_MEMLOCK` or push small machines into OOM, so only the
/// wipe-on-drop and (where available) `MADV_DONTDUMP`/`MADV_WIPEONFORK`
/// protections apply.
const MAX_LOCKABLE_BYTES: usize = 64 * 1024 * 1024;

/// A page-aligned, kernel-zeroed, exclusively owned OS allocation whose
/// bytes are volatile-zeroized (while still pinned, if locked) and whose
/// pages are released directly back to the OS — never to an allocator
/// free-list — when dropped.
///
/// Private building block of [`LockedKey32`] and [`GuardedSlice`].
/// `ptr`/`byte_len` describe the entire owned mapping for its lifetime.
#[cfg(any(unix, windows))]
struct OsPages {
    ptr: *mut u8,
    /// Total bytes of the mapping; an exact OS-page multiple on Unix.
    byte_len: usize,
    /// `mlock` (Unix) / `VirtualLock` (Windows) accepted.
    locked: bool,
    /// `MADV_DONTDUMP` accepted (Linux/Android only).
    dontdump: bool,
    /// `MADV_WIPEONFORK` accepted (Linux/Android only).
    wipeonfork: bool,
}

#[cfg(unix)]
impl OsPages {
    /// Maps `byte_len` bytes (rounded up to an exact page multiple) of
    /// fresh, kernel-zeroed, private anonymous memory, hardened with
    /// `madvise` where the kernel offers it. `None` if the mapping fails
    /// (or `byte_len` is zero): the caller falls back to a wiped heap
    /// buffer.
    fn alloc_zeroed(byte_len: usize) -> Option<Self> {
        if byte_len == 0 {
            return None;
        }
        let page = os_page_size();
        // Round up to an exact multiple of the OS page size so one
        // `munmap` releases the whole mapping.
        let rounded = byte_len.checked_add(page - 1)? & !(page - 1);
        // SAFETY: asks the kernel for a fresh private anonymous mapping.
        // On failure it returns MAP_FAILED and touches nothing; on success
        // the whole range is page-aligned and reads as zero.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                rounded,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return None;
        }
        let mut pages = Self {
            ptr: raw.cast::<u8>(),
            byte_len: rounded,
            locked: false,
            dontdump: false,
            wipeonfork: false,
        };
        pages.harden_against_dumps_and_forks();
        Some(pages)
    }

    /// Best-effort `mlock`. On refusal (`RLIMIT_MEMLOCK == 0` in a
    /// restricted container, say) `locked` stays `false`; the
    /// zero-on-drop wipe always applies.
    fn try_lock(&mut self) -> bool {
        // SAFETY: `ptr`/`byte_len` describe our live, page-aligned mapping.
        self.locked = unsafe { libc::mlock(self.ptr.cast::<libc::c_void>(), self.byte_len) == 0 };
        self.locked
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn harden_against_dumps_and_forks(&mut self) {
        // SAFETY: `ptr`/`byte_len` describe our live, page-aligned mapping.
        self.dontdump = unsafe {
            libc::madvise(
                self.ptr.cast::<libc::c_void>(),
                self.byte_len,
                libc::MADV_DONTDUMP,
            ) == 0
        };
        // A forked child (an `ffmpeg` thumbnail helper, for example) gets
        // the pages pre-zeroed by the kernel instead of inheriting them.
        // SAFETY: `ptr`/`byte_len` describe our live, page-aligned mapping.
        self.wipeonfork = unsafe {
            libc::madvise(
                self.ptr.cast::<libc::c_void>(),
                self.byte_len,
                libc::MADV_WIPEONFORK,
            ) == 0
        };
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn harden_against_dumps_and_forks(&mut self) {}
}

#[cfg(unix)]
impl Drop for OsPages {
    fn drop(&mut self) {
        // Wipe every byte while the mapping is still (possibly) pinned,
        // then unlock and hand the zeroed pages straight back to the OS.
        // SAFETY: `ptr`/`byte_len` describe our live, page-aligned mapping,
        // released exactly once here and never aliased elsewhere.
        unsafe {
            std::slice::from_raw_parts_mut(self.ptr, self.byte_len).zeroize();
            if self.locked {
                let _ = libc::munlock(self.ptr.cast::<libc::c_void>(), self.byte_len);
            }
            let _ = libc::munmap(self.ptr.cast::<libc::c_void>(), self.byte_len);
        }
    }
}

#[cfg(windows)]
impl OsPages {
    /// Commits fresh, kernel-zeroed private pages. `None` if the
    /// allocation fails (or `byte_len` is zero): the caller falls back to
    /// a wiped heap buffer.
    fn alloc_zeroed(byte_len: usize) -> Option<Self> {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
        };
        if byte_len == 0 {
            return None;
        }
        // SAFETY: reserves and commits fresh private pages. Returns null on
        // failure; on success the range reads as zero. VirtualAlloc rounds
        // the size up to whole pages itself, and the entire region is
        // released by one `VirtualFree(MEM_RELEASE)` on drop.
        let raw = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                byte_len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if raw.is_null() {
            return None;
        }
        Some(Self {
            ptr: raw.cast::<u8>(),
            byte_len,
            locked: false,
            dontdump: false,
            wipeonfork: false,
        })
    }

    /// Best-effort `VirtualLock`; see [`OsPages::try_lock`] on Unix.
    fn try_lock(&mut self) -> bool {
        use windows_sys::Win32::System::Memory::VirtualLock;
        // SAFETY: `ptr`/`byte_len` describe our live committed region.
        self.locked =
            unsafe { VirtualLock(self.ptr.cast::<core::ffi::c_void>(), self.byte_len) != 0 };
        self.locked
    }
}

#[cfg(windows)]
impl Drop for OsPages {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree, VirtualUnlock};
        // Wipe every byte while the region is still (possibly) pinned,
        // then unlock and release the whole region to the OS.
        // SAFETY: `ptr` is the base of our live committed region, released
        // exactly once here and never aliased elsewhere. With
        // MEM_RELEASE, `dwSize` must be 0 (the whole region is freed).
        unsafe {
            std::slice::from_raw_parts_mut(self.ptr, self.byte_len).zeroize();
            if self.locked {
                let _ = VirtualUnlock(self.ptr.cast::<core::ffi::c_void>(), self.byte_len);
            }
            let _ = VirtualFree(self.ptr.cast::<core::ffi::c_void>(), 0, MEM_RELEASE);
        }
    }
}

/// The OS page size, used to round Unix mappings up to whole pages.
#[cfg(unix)]
fn os_page_size() -> usize {
    // SAFETY: `sysconf` only reads a kernel constant.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size > 0 { size as usize } else { 4096 }
}

/// Guaranteed alignment of freshly allocated OS pages.
#[cfg(unix)]
fn os_page_alignment() -> usize {
    os_page_size()
}

/// Guaranteed alignment of freshly allocated OS pages (VirtualAlloc always
/// returns page-aligned memory; 4 KiB on every supported Windows target).
#[cfg(windows)]
fn os_page_alignment() -> usize {
    4096
}

/// A 32-byte secret key on a dedicated, exclusively owned OS page, locked
/// into non-swappable RAM on a best-effort basis and volatile-zeroized
/// before the page is handed back to the OS on drop.
///
/// The page never moves for as long as this value lives, so the locked
/// virtual address is stable when `LockedKey32` is moved between structs
/// or threads. Where the kernel offers it (Linux/Android) the page is
/// additionally kept out of core dumps (`MADV_DONTDUMP`) and zeroed in
/// forked children (`MADV_WIPEONFORK`).
///
/// If the OS page allocation fails, the key falls back to a `Zeroizing`
/// heap box: still wiped on drop, but not locked ([`is_locked`] reports
/// `false`) — locking a heap slab would reintroduce the page-sharing
/// interference this dedicated page exists to prevent.
///
/// [`is_locked`]: LockedKey32::is_locked
pub struct LockedKey32 {
    inner: KeyInner,
}

enum KeyInner {
    /// Dedicated OS page; the key bytes live at its start.
    #[cfg(any(unix, windows))]
    Page(OsPages),
    /// OS allocation failed (or the platform has no page allocator): a
    /// zeroized-on-drop heap box instead. Boxed so that moving the
    /// `LockedKey32` never leaves an unwiped copy of the key behind.
    Heap(Zeroizing<Box<[u8]>>),
}

// SAFETY: `LockedKey32` is plain owned bytes on exclusively owned pages or
// in a heap box; it has no thread affinity and no interior mutability, so
// moving it to another thread is as sound as moving the byte array itself.
unsafe impl Send for LockedKey32 {}
// SAFETY: `&LockedKey32` only ever reads; shared access is safe.
unsafe impl Sync for LockedKey32 {}

impl LockedKey32 {
    /// Allocates a dedicated OS page, locks it in RAM before copying
    /// `secret` into it, then wipes the temporary `Zeroizing` input.
    pub fn new(secret: Zeroizing<[u8; 32]>) -> Self {
        #[cfg(any(unix, windows))]
        let mut secret = secret;
        #[cfg(any(unix, windows))]
        {
            if let Some(mut page) = OsPages::alloc_zeroed(32) {
                // 32 bytes is always far below MAX_LOCKABLE_BYTES, so the
                // master-key page always attempts the lock.
                page.try_lock();
                // SAFETY: the fresh page has room for 32 bytes and is
                // exclusively owned by this instance.
                unsafe { std::ptr::copy_nonoverlapping(secret.as_ptr(), page.ptr, 32) };
                secret.zeroize();
                return Self {
                    inner: KeyInner::Page(page),
                };
            }
        }
        Self {
            inner: KeyInner::Heap(Zeroizing::new(Box::new(*secret))),
        }
    }

    /// The raw 32-byte key.
    pub fn as_bytes(&self) -> &[u8; 32] {
        match &self.inner {
            #[cfg(any(unix, windows))]
            KeyInner::Page(page) => {
                // SAFETY: the page holds 32 exclusively owned, initialized
                // bytes and outlives the borrow.
                unsafe { &*page.ptr.cast::<[u8; 32]>() }
            }
            // The heap fallback always stores exactly 32 bytes, so this
            // conversion cannot fail.
            KeyInner::Heap(buf) => {
                let bytes: &[u8] = buf;
                bytes
                    .try_into()
                    .expect("heap fallback always stores exactly 32 bytes")
            }
        }
    }

    /// `true` if the OS pinned the page in non-swappable RAM (`mlock` on
    /// Unix, `VirtualLock` on Windows).
    pub fn is_locked(&self) -> bool {
        match &self.inner {
            #[cfg(any(unix, windows))]
            KeyInner::Page(page) => page.locked,
            KeyInner::Heap(_) => false,
        }
    }

    /// Allocates an independent copy of the same key on its own dedicated
    /// page, so dropping either copy can never unlock or wipe the other.
    pub fn duplicate(&self) -> Self {
        Self::new(Zeroizing::new(*self.as_bytes()))
    }
}

impl fmt::Debug for LockedKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedKey32")
            .field("locked", &self.is_locked())
            .finish_non_exhaustive()
    }
}

/// A zero-initialized slice of `len` elements on exclusively owned,
/// page-aligned OS pages that are volatile-zeroized, unlocked, and returned
/// directly to the OS on drop — every path, `Ok`, `Err`, and panic unwind.
///
/// Built for the Argon2id KDF workspace (`[argon2::Block]`), whose final
/// 1 KiB block regenerates the derived key outright, making the whole
/// slice key-equivalent material. Best-effort hardening, in order of
/// application: `MADV_DONTDUMP`/`MADV_WIPEONFORK` (Linux/Android, no
/// `RLIMIT_MEMLOCK` cost), then `mlock`/`VirtualLock` when the allocation
/// is at most [`MAX_LOCKABLE_BYTES`], and always the wipe-on-drop.
///
/// If the OS allocation fails, this still succeeds, on a `Zeroizing` heap
/// buffer: same elements, same wipe-on-drop, no lock, no dump exclusion.
pub struct GuardedSlice<T: Zeroize + Default + Copy> {
    inner: SliceInner<T>,
}

enum SliceInner<T: Zeroize + Default + Copy> {
    #[cfg(any(unix, windows))]
    Os {
        pages: OsPages,
        len: usize,
    },
    Heap(Zeroizing<Box<[T]>>),
}

// SAFETY: the elements are exclusively owned; sending the guard is as
// sound as sending the equivalent `Box<[T]>`, provided T itself is `Send`.
unsafe impl<T: Zeroize + Default + Copy + Send> Send for GuardedSlice<T> {}
// SAFETY: `&GuardedSlice` only ever reads; shared access is safe.
unsafe impl<T: Zeroize + Default + Copy + Sync> Sync for GuardedSlice<T> {}

impl<T: Zeroize + Default + Copy> GuardedSlice<T> {
    /// Allocates a zero-initialized slice of `len` elements on exclusively
    /// owned OS pages.
    pub fn new(len: usize) -> Self {
        #[cfg(any(unix, windows))]
        {
            // Only use OS pages when they satisfy T's alignment (fresh
            // pages are at least 4 KiB-aligned; every type we use needs
            // far less).
            if std::mem::align_of::<T>() <= os_page_alignment()
                && let Some(bytes) = len.checked_mul(std::mem::size_of::<T>())
                && let Some(mut pages) = OsPages::alloc_zeroed(bytes)
            {
                // The kernel already zeroed the pages; initialize via
                // `MaybeUninit<T>` so we never form `&mut [T]` over raw zero
                // bytes before `T::default()` is written (sound even for types
                // where all-zeros is not a valid bit pattern).
                // SAFETY: `pages.ptr` describes `len` T-aligned,
                // exclusively owned, writable bytes.
                unsafe {
                    std::slice::from_raw_parts_mut(
                        pages.ptr.cast::<std::mem::MaybeUninit<T>>(),
                        len,
                    )
                    .fill(std::mem::MaybeUninit::new(T::default()));
                }
                // Best-effort lock for workspaces up to the cap; the
                // wipe-on-drop guarantee never depends on it.
                if pages.byte_len <= MAX_LOCKABLE_BYTES {
                    pages.try_lock();
                }
                return Self {
                    inner: SliceInner::Os { pages, len },
                };
            }
        }
        Self {
            inner: SliceInner::Heap(Zeroizing::new(vec![T::default(); len].into_boxed_slice())),
        }
    }

    /// Number of elements.
    pub fn len(&self) -> usize {
        match &self.inner {
            #[cfg(any(unix, windows))]
            SliceInner::Os { len, .. } => *len,
            SliceInner::Heap(buf) => buf.len(),
        }
    }

    /// `true` if the slice holds no elements.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The elements. Reads only; mutation goes through
    /// [`as_mut_slice`](Self::as_mut_slice).
    pub fn as_slice(&self) -> &[T] {
        match &self.inner {
            #[cfg(any(unix, windows))]
            SliceInner::Os { pages, len } => {
                // SAFETY: `pages.ptr` describes `len` initialized,
                // exclusively owned, T-aligned elements outliving the
                // borrow.
                unsafe { std::slice::from_raw_parts(pages.ptr.cast::<T>(), *len) }
            }
            SliceInner::Heap(buf) => buf,
        }
    }

    /// The elements, mutably. Writing KDF state through this is exactly
    /// what the type is for.
    pub fn as_mut_slice(&mut self) -> &mut [T] {
        match &mut self.inner {
            #[cfg(any(unix, windows))]
            SliceInner::Os { pages, len } => {
                // SAFETY: `pages.ptr` describes `len` initialized,
                // exclusively owned, T-aligned elements; `&mut self` pins
                // the borrow for the returned lifetime.
                unsafe { std::slice::from_raw_parts_mut(pages.ptr.cast::<T>(), *len) }
            }
            SliceInner::Heap(buf) => buf,
        }
    }

    /// `true` if the OS pinned the pages in non-swappable RAM.
    pub fn is_locked(&self) -> bool {
        match &self.inner {
            #[cfg(any(unix, windows))]
            SliceInner::Os { pages, .. } => pages.locked,
            SliceInner::Heap(_) => false,
        }
    }
}

impl<T: Zeroize + Default + Copy> AsRef<[T]> for GuardedSlice<T> {
    fn as_ref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T: Zeroize + Default + Copy> AsMut<[T]> for GuardedSlice<T> {
    fn as_mut(&mut self) -> &mut [T] {
        self.as_mut_slice()
    }
}

impl<T: Zeroize + Default + Copy> fmt::Debug for GuardedSlice<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted by hand: length and hardening state only, never element
        // contents (this is key-equivalent KDF state).
        match &self.inner {
            #[cfg(any(unix, windows))]
            SliceInner::Os { pages, len } => f
                .debug_struct("GuardedSlice")
                .field("len", len)
                .field("locked", &pages.locked)
                .field("dontdump", &pages.dontdump)
                .field("wipeonfork", &pages.wipeonfork)
                .finish_non_exhaustive(),
            SliceInner::Heap(buf) => f
                .debug_struct("GuardedSlice")
                .field("len", &buf.len())
                .field("locked", &false)
                .finish_non_exhaustive(),
        }
    }
}

// Drop needs no manual implementation: on the OS path, `OsPages`'s own
// `Drop` volatile-zeroizes every byte of the mapping (covering all
// elements plus the page tail), unlocks, and returns the pages to the OS;
// on the heap path, `Zeroizing<Box<[T]>>` wipes the elements itself.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_key_round_trip_duplicate_and_non_leaking_debug() {
        let key = LockedKey32::new(Zeroizing::new([0xA5u8; 32]));
        assert_eq!(key.as_bytes(), &[0xA5u8; 32]);

        let dup = key.duplicate();
        assert_eq!(dup.as_bytes(), &[0xA5u8; 32]);
        assert_ne!(
            key.as_bytes().as_ptr(),
            dup.as_bytes().as_ptr(),
            "duplicate must own an independent dedicated page"
        );

        let dbg = format!("{key:?}");
        assert!(dbg.contains("LockedKey32"));
        assert!(!dbg.contains("165"), "Debug must never print key bytes");
        assert!(!dbg.contains("a5"), "Debug must never print key bytes");
    }

    #[test]
    fn locked_key_move_preserves_pinned_address() {
        let key = LockedKey32::new(Zeroizing::new([0x3Cu8; 32]));
        let addr_before = key.as_bytes().as_ptr() as usize;
        let moved = key;
        let addr_after = moved.as_bytes().as_ptr() as usize;
        assert_eq!(addr_before, addr_after);
        assert_eq!(moved.as_bytes(), &[0x3Cu8; 32]);
    }

    #[test]
    fn locked_key_duplicate_owns_independent_page() {
        // munlock/mmap round trips are per-page: dropping one copy must
        // leave the other's page (and its lock) untouched. (The lock
        // itself is best-effort and can differ between two pages under a
        // tiny RLIMIT_MEMLOCK, so only ownership semantics are asserted.)
        let key = LockedKey32::new(Zeroizing::new([0x5Eu8; 32]));
        let dup = key.duplicate();
        assert_ne!(
            key.as_bytes().as_ptr(),
            dup.as_bytes().as_ptr(),
            "duplicate must own an independent dedicated page"
        );
        drop(key);
        assert_eq!(dup.as_bytes(), &[0x5Eu8; 32]);
        // Still usable and droppable after the sibling went away.
        let again = dup.duplicate();
        assert_eq!(again.as_bytes(), &[0x5Eu8; 32]);
    }

    #[test]
    fn guarded_slice_is_zero_initialized_and_mutable() {
        // 4096 + 37 bytes crosses a page boundary.
        let mut g = GuardedSlice::<u8>::new(4096 + 37);
        assert_eq!(g.len(), 4096 + 37);
        assert!(!g.is_empty());
        assert!(g.as_slice().iter().all(|&b| b == 0));
        g.as_mut_slice().fill(0xEE);
        assert!(g.as_slice().iter().all(|&b| b == 0xEE));
    }

    #[test]
    fn guarded_slice_move_preserves_address() {
        let mut g = GuardedSlice::<u8>::new(128);
        g.as_mut_slice()[0] = 7;
        let ptr = g.as_slice().as_ptr();
        let moved = g;
        assert_eq!(moved.as_slice().as_ptr(), ptr);
        assert_eq!(moved.as_slice()[0], 7);
        assert_eq!(moved.len(), 128);
    }

    #[test]
    fn guarded_slice_zero_length() {
        let mut g = GuardedSlice::<u8>::new(0);
        assert!(g.is_empty());
        assert_eq!(g.len(), 0);
        assert!(g.as_slice().is_empty());
        assert!(g.as_mut_slice().is_empty());
        assert!(!g.is_locked());
    }

    #[test]
    fn guarded_slice_redacted_debug() {
        let mut g = GuardedSlice::<u8>::new(64);
        g.as_mut_slice().fill(0xAB);
        let dbg = format!("{g:?}");
        assert!(dbg.contains("GuardedSlice"));
        assert!(dbg.contains("len"));
        assert!(!dbg.contains("171"), "Debug must never print elements");
        assert!(!dbg.contains("ab"), "Debug must never print elements");
    }

    #[test]
    fn guarded_slice_drop_cycles_return_pages_to_os() {
        // The wipe itself is unobservable by construction (fresh anonymous
        // pages always read as zero), but repeated alloc → write → drop
        // cycles exercise the mmap → wipe → (unlock) → munmap path, and
        // 512 pages at a time prove pages actually return to the OS
        // instead of leaking the mapping.
        for _ in 0..64 {
            let mut g = GuardedSlice::<u8>::new(2 * 1024 * 1024);
            g.as_mut_slice().fill(0x5A);
        }
    }

    #[test]
    fn guarded_slice_accepts_wide_aligned_elements() {
        // Mimics the real caller, argon2::Block: 1 KiB elements with a
        // wider alignment requirement.
        #[derive(Clone, Copy)]
        #[repr(align(64))]
        struct Wide([u64; 128]);

        impl Default for Wide {
            fn default() -> Self {
                Wide([0u64; 128])
            }
        }

        impl zeroize::Zeroize for Wide {
            fn zeroize(&mut self) {
                self.0.zeroize();
            }
        }

        let mut g = GuardedSlice::<Wide>::new(1024);
        assert_eq!(g.len(), 1024);
        assert!(g.as_slice().iter().all(|w| w.0 == [0u64; 128]));
        g.as_mut_slice()[7].0[3] = 9;
        assert_eq!(g.as_slice()[7].0[3], 9);
    }
}
