//! Hybrid zero-plaintext scratch buffer for archive creation and extraction.
//!
//! - Small payloads (`<= spill_threshold`, default 32 MiB) stay strictly inside
//!   a `Zeroizing<Vec<u8>>` buffer in RAM with zero disk I/O.
//! - Larger payloads automatically spill to an ephemeral file in app-private
//!   storage encrypted page-by-page with XChaCha20-Poly1305 under a fresh
//!   random 256-bit key held only in `Zeroizing<[u8; 32]>` RAM. Plaintext
//!   never touches disk, and the spill file + key are destroyed on `Drop`.

use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Default RAM threshold before spilling to ephemeral-key encrypted pages (32 MiB).
pub const DEFAULT_SPILL_THRESHOLD: u64 = 32 * 1024 * 1024;

/// Plaintext bytes per encrypted scratch page (64 KiB).
const PAGE_PLAIN: usize = 64 * 1024;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const PAGE_DISK: usize = NONCE_LEN + PAGE_PLAIN + TAG_LEN;
const AAD_DOMAIN: &[u8] = b"PYXIS-ARCH-SCRATCH-V1";
const SPILL_PREFIX: &str = ".pyxis-arch-";
const SPILL_SUFFIX: &str = ".tmp";

/// Best-effort cleanup of any stale encrypted scratch files left behind by a
/// hard crash (e.g. OS kill). Harmless if `dir` does not exist yet.
pub fn cleanup_stale_scratch_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if s.starts_with(SPILL_PREFIX) && s.ends_with(SPILL_SUFFIX) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Seekable `Read + Write + Seek` buffer that keeps small payloads in wiped
/// RAM and transparently spills larger payloads to an ephemeral-key encrypted
/// file so plaintext never touches disk.
pub struct ArchiveScratch {
    inner: ScratchInner,
    pos: u64,
    len: u64,
    max_bytes: u64,
    spill_threshold: u64,
    spill_dir: PathBuf,
    create_dir: bool,
}

enum ScratchInner {
    Ram(Zeroizing<Vec<u8>>),
    Spilled(EncryptedSpill),
}

struct EncryptedSpill {
    path: PathBuf,
    file: Option<File>,
    key: Zeroizing<[u8; 32]>,
    file_id: [u8; 16],
    /// Number of encrypted pages currently materialized on disk.
    disk_pages: u64,
    /// Single cached plaintext page (64 KiB) for fast sequential I/O.
    cached_idx: Option<u64>,
    cached_page: Zeroizing<Vec<u8>>,
    dirty: bool,
}

impl Drop for EncryptedSpill {
    fn drop(&mut self) {
        // Close the file handle first (required on Windows before unlink).
        let _ = self.file.take();
        let _ = fs::remove_file(&self.path);
    }
}

impl EncryptedSpill {
    fn create(dir: &Path, create_dir: bool) -> io::Result<Self> {
        if create_dir {
            fs::create_dir_all(dir)?;
        }
        let mut key = Zeroizing::new([0u8; 32]);
        let mut file_id = [0u8; 16];
        getrandom::fill(&mut *key).map_err(|_| io::Error::other("OS randomness failed"))?;
        getrandom::fill(&mut file_id).map_err(|_| io::Error::other("OS randomness failed"))?;

        let mut hex = String::with_capacity(32);
        for b in file_id {
            hex.push_str(&format!("{b:02x}"));
        }
        let path = dir.join(format!("{SPILL_PREFIX}{hex}{SPILL_SUFFIX}"));

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&path)?;

        Ok(Self {
            path,
            file: Some(file),
            key,
            file_id,
            disk_pages: 0,
            cached_idx: None,
            cached_page: Zeroizing::new(vec![0u8; PAGE_PLAIN]),
            dirty: false,
        })
    }

    fn aad(&self, page_idx: u64) -> [u8; 45] {
        let mut out = [0u8; 45];
        out[..21].copy_from_slice(AAD_DOMAIN);
        out[21..37].copy_from_slice(&self.file_id);
        out[37..45].copy_from_slice(&page_idx.to_le_bytes());
        out
    }

    fn flush_cached(&mut self) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        let Some(page_idx) = self.cached_idx else {
            self.dirty = false;
            return Ok(());
        };

        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|_| io::Error::other("OS randomness failed"))?;
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        let aad = self.aad(page_idx);
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &self.cached_page,
                    aad: &aad,
                },
            )
            .map_err(|_| io::Error::other("Scratch page encryption failed"))?;
        debug_assert_eq!(ct.len(), PAGE_PLAIN + TAG_LEN);

        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("Scratch file closed"))?;
        let disk_off = page_idx
            .checked_mul(PAGE_DISK as u64)
            .ok_or_else(|| io::Error::other("Scratch offset overflow"))?;
        file.seek(SeekFrom::Start(disk_off))?;
        file.write_all(&nonce_bytes)?;
        file.write_all(&ct)?;
        if page_idx >= self.disk_pages {
            self.disk_pages = page_idx + 1;
        }
        self.dirty = false;
        Ok(())
    }

    fn load_page(&mut self, page_idx: u64) -> io::Result<()> {
        if self.cached_idx == Some(page_idx) {
            return Ok(());
        }
        self.flush_cached()?;

        if page_idx >= self.disk_pages {
            self.cached_page.fill(0);
            self.cached_idx = Some(page_idx);
            self.dirty = false;
            return Ok(());
        }

        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("Scratch file closed"))?;
        let disk_off = page_idx
            .checked_mul(PAGE_DISK as u64)
            .ok_or_else(|| io::Error::other("Scratch offset overflow"))?;
        file.seek(SeekFrom::Start(disk_off))?;
        let mut raw = vec![0u8; PAGE_DISK];
        file.read_exact(&mut raw)?;

        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        let aad = self.aad(page_idx);
        // Decrypt directly into the `Zeroizing` page buffer so no unwiped
        // plaintext `Vec` is ever allocated on the heap (F11).
        self.cached_idx = None;
        self.dirty = false;
        if self.cached_page.len() != PAGE_PLAIN {
            self.cached_page.fill(0);
            return Err(io::Error::other("Scratch page size mismatch"));
        }
        self.cached_page
            .copy_from_slice(&raw[NONCE_LEN..NONCE_LEN + PAGE_PLAIN]);
        let tag = Tag::from_slice(&raw[NONCE_LEN + PAGE_PLAIN..]);
        if cipher
            .decrypt_in_place_detached(
                XNonce::from_slice(&raw[..NONCE_LEN]),
                &aad,
                &mut self.cached_page,
                tag,
            )
            .is_err()
        {
            self.cached_page.fill(0);
            return Err(io::Error::other("Scratch page authentication failed"));
        }
        self.cached_idx = Some(page_idx);
        Ok(())
    }

    fn write_at(&mut self, mut offset: u64, mut src: &[u8]) -> io::Result<()> {
        while !src.is_empty() {
            let page_idx = offset / (PAGE_PLAIN as u64);
            let page_off = (offset % (PAGE_PLAIN as u64)) as usize;
            let take = src.len().min(PAGE_PLAIN - page_off);

            // If we are overwriting an entire new page, avoid a pointless disk read.
            if self.cached_idx != Some(page_idx) {
                if take == PAGE_PLAIN {
                    self.flush_cached()?;
                    self.cached_idx = Some(page_idx);
                } else {
                    self.load_page(page_idx)?;
                }
            }

            self.cached_page[page_off..page_off + take].copy_from_slice(&src[..take]);
            self.dirty = true;
            offset += take as u64;
            src = &src[take..];
        }
        Ok(())
    }

    fn read_at(&mut self, mut offset: u64, mut dst: &mut [u8]) -> io::Result<usize> {
        let mut total = 0usize;
        while !dst.is_empty() {
            let page_idx = offset / (PAGE_PLAIN as u64);
            let page_off = (offset % (PAGE_PLAIN as u64)) as usize;
            let take = dst.len().min(PAGE_PLAIN - page_off);
            self.load_page(page_idx)?;
            dst[..take].copy_from_slice(&self.cached_page[page_off..page_off + take]);
            offset += take as u64;
            total += take;
            dst = &mut dst[take..];
        }
        Ok(total)
    }
}

impl ArchiveScratch {
    pub fn new(spill_dir: PathBuf, max_bytes: u64) -> Self {
        Self::with_threshold(spill_dir, max_bytes, DEFAULT_SPILL_THRESHOLD)
    }

    pub fn with_threshold(spill_dir: PathBuf, max_bytes: u64, spill_threshold: u64) -> Self {
        Self {
            inner: ScratchInner::Ram(Zeroizing::new(Vec::new())),
            pos: 0,
            len: 0,
            max_bytes,
            spill_threshold,
            spill_dir,
            create_dir: true,
        }
    }

    /// Controls whether spilling may create `spill_dir` if missing.
    ///
    /// On pyxisOS (`LAW-02.3`), `/run/pyxis/scratch` must already exist as the
    /// systemd tmpfs mount; setting `create_dir = false` ensures spilling fails
    /// closed if it disappeared instead of creating a directory elsewhere.
    pub fn with_create_dir(mut self, create_dir: bool) -> Self {
        self.create_dir = create_dir;
        self
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is_spilled(&self) -> bool {
        matches!(self.inner, ScratchInner::Spilled(_))
    }

    #[cfg(test)]
    pub(crate) fn spill_path(&self) -> Option<&Path> {
        match &self.inner {
            ScratchInner::Ram(_) => None,
            ScratchInner::Spilled(s) => Some(&s.path),
        }
    }

    pub fn rewind_for_read(&mut self) -> io::Result<()> {
        self.flush()?;
        self.pos = 0;
        Ok(())
    }

    fn ensure_spilled(&mut self) -> io::Result<()> {
        if matches!(self.inner, ScratchInner::Spilled(_)) {
            return Ok(());
        }
        let mut spill = EncryptedSpill::create(&self.spill_dir, self.create_dir)?;
        if let ScratchInner::Ram(buf) = &self.inner
            && !buf.is_empty()
        {
            spill.write_at(0, buf)?;
            spill.flush_cached()?;
        }
        self.inner = ScratchInner::Spilled(spill);
        Ok(())
    }
}

impl Write for ArchiveScratch {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let end = self
            .pos
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::FileTooLarge, "Archive size overflow"))?;
        if end > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "Archive exceeds the maximum safe size limit.",
            ));
        }

        if end > self.spill_threshold && matches!(self.inner, ScratchInner::Ram(_)) {
            self.ensure_spilled()?;
        }

        match &mut self.inner {
            ScratchInner::Ram(ram) => {
                let end_usize = usize::try_from(end).map_err(|_| {
                    io::Error::new(io::ErrorKind::FileTooLarge, "Archive size overflow")
                })?;
                if ram.len() < end_usize {
                    ram.resize(end_usize, 0);
                }
                let start_usize = self.pos as usize;
                ram[start_usize..end_usize].copy_from_slice(buf);
            }
            ScratchInner::Spilled(spill) => {
                // If seeking past current EOF, materialize zero pages up to `self.pos`.
                if self.pos > self.len {
                    let gap_end = self.pos;
                    let mut cur = self.len;
                    let zeros = [0u8; 4096];
                    while cur < gap_end {
                        let step = ((gap_end - cur) as usize).min(zeros.len());
                        spill.write_at(cur, &zeros[..step])?;
                        cur += step as u64;
                    }
                }
                spill.write_at(self.pos, buf)?;
            }
        }

        self.pos = end;
        if end > self.len {
            self.len = end;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let ScratchInner::Spilled(spill) = &mut self.inner {
            spill.flush_cached()?;
        }
        Ok(())
    }
}

impl Read for ArchiveScratch {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.pos >= self.len {
            return Ok(0);
        }
        let avail = (self.len - self.pos).min(out.len() as u64) as usize;
        match &mut self.inner {
            ScratchInner::Ram(ram) => {
                let start = self.pos as usize;
                out[..avail].copy_from_slice(&ram[start..start + avail]);
            }
            ScratchInner::Spilled(spill) => {
                spill.read_at(self.pos, &mut out[..avail])?;
            }
        }
        self.pos += avail as u64;
        Ok(avail)
    }
}

impl Seek for ArchiveScratch {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target: i128 = match pos {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::End(delta) => i128::from(self.len) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Cannot seek before start of scratch buffer.",
            ));
        }
        let target_u64 = u64::try_from(target)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Seek offset overflow."))?;
        if target_u64 > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "Seek exceeds the maximum safe scratch size.",
            ));
        }
        self.pos = target_u64;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ram_mode_round_trips_and_patches_header_via_seek() {
        let tmp = tempfile::tempdir().unwrap();
        let mut s =
            ArchiveScratch::with_threshold(tmp.path().to_path_buf(), 1024 * 1024, 64 * 1024);
        s.write_all(b"HEADER__payload-body").unwrap();
        s.seek(SeekFrom::Start(0)).unwrap();
        s.write_all(b"PATCHED!").unwrap();
        assert!(!s.is_spilled());
        assert_eq!(s.len(), 20);

        s.rewind_for_read().unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        assert_eq!(&got, b"PATCHED!payload-body");
    }

    #[test]
    fn encrypted_spill_hides_plaintext_on_disk_and_cleans_up_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let secret_marker = b"TOP_SECRET_PYXIS_PLAINTEXT_MARKER_998877";
        let spill_path: PathBuf;

        {
            // Force spill past 4 KiB to test multi-page encrypted spillover.
            let mut s =
                ArchiveScratch::with_threshold(tmp.path().to_path_buf(), 2 * 1024 * 1024, 4096);
            let mut expected = Vec::new();
            for i in 0..3000u32 {
                let mut block = secret_marker.to_vec();
                block.extend_from_slice(&i.to_le_bytes());
                s.write_all(&block).unwrap();
                expected.extend_from_slice(&block);
            }
            assert!(s.is_spilled());
            // Patch the very beginning after spilling (like ZIP/7z header fixup).
            s.seek(SeekFrom::Start(0)).unwrap();
            s.write_all(b"7z\xBC\xAF\x27\x1C").unwrap();
            expected[..6].copy_from_slice(b"7z\xBC\xAF\x27\x1C");
            s.flush().unwrap();

            spill_path = s.spill_path().unwrap().to_path_buf();
            let on_disk = fs::read(&spill_path).unwrap();
            assert!(!on_disk.is_empty());
            assert!(
                !on_disk
                    .windows(secret_marker.len())
                    .any(|w| w == secret_marker),
                "plaintext leaked into encrypted scratch file!"
            );

            s.rewind_for_read().unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).unwrap();
            assert_eq!(got, expected);
        }

        // File must be removed immediately when ArchiveScratch drops.
        assert!(!spill_path.exists());
    }

    #[test]
    fn size_cap_and_seek_bounds_are_enforced() {
        let tmp = tempfile::tempdir().unwrap();
        let mut s = ArchiveScratch::with_threshold(tmp.path().to_path_buf(), 100, 64);
        s.write_all(&[7u8; 100]).unwrap();
        let err = s.write(&[1]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::FileTooLarge);
        assert_eq!(s.len(), 100);

        assert_eq!(
            s.seek(SeekFrom::Current(-200)).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            s.seek(SeekFrom::End(1)).unwrap_err().kind(),
            io::ErrorKind::FileTooLarge
        );
        assert_eq!(s.seek(SeekFrom::End(-10)).unwrap(), 90);
        let mut tail = Vec::new();
        s.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, [7u8; 10]);
        // Reading past the end is just EOF.
        assert_eq!(s.read(&mut [0u8; 4]).unwrap(), 0);
    }

    #[test]
    fn seeking_past_the_end_after_a_spill_fills_the_gap_with_zeros() {
        let tmp = tempfile::tempdir().unwrap();
        let mut s = ArchiveScratch::with_threshold(tmp.path().to_path_buf(), 1 << 20, 16);
        s.write_all(b"0123456789abcdefXYZ").unwrap();
        assert!(s.is_spilled());
        s.seek(SeekFrom::Start(PAGE_PLAIN as u64 + 5)).unwrap();
        s.write_all(b"END").unwrap();
        s.rewind_for_read().unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        assert_eq!(got.len(), PAGE_PLAIN + 8);
        assert_eq!(&got[..19], b"0123456789abcdefXYZ");
        assert!(got[19..PAGE_PLAIN + 5].iter().all(|&b| b == 0));
        assert_eq!(&got[PAGE_PLAIN + 5..], b"END");
    }

    #[test]
    fn tampered_or_swapped_spill_pages_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let fill = |s: &mut ArchiveScratch| {
            for page in 0..3u8 {
                s.write_all(&vec![page + 1; PAGE_PLAIN]).unwrap();
            }
            s.flush().unwrap();
            // Leave page 2 (the last) in the RAM cache, so pages 0 and 1
            // are re-read from disk below.
            s.rewind_for_read().unwrap();
            std::io::copy(s, &mut std::io::sink()).unwrap();
        };
        let read_all = |s: &mut ArchiveScratch| {
            s.seek(SeekFrom::Start(0)).unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).map(|_| out)
        };

        // Untouched: reads back.
        let mut s = ArchiveScratch::with_threshold(tmp.path().to_path_buf(), 1 << 20, 1024);
        fill(&mut s);
        assert_eq!(read_all(&mut s).unwrap().len(), 3 * PAGE_PLAIN);

        // One flipped ciphertext bit.
        let path = s.spill_path().unwrap().to_path_buf();
        let mut disk = fs::read(&path).unwrap();
        disk[PAGE_DISK + NONCE_LEN + 100] ^= 1;
        fs::write(&path, &disk).unwrap();
        let err = read_all(&mut s).unwrap_err();
        assert!(err.to_string().contains("authentication"), "{err}");
        drop(s);

        // Pages 0 and 1 swapped: each is authentic, but bound to its index.
        let mut s = ArchiveScratch::with_threshold(tmp.path().to_path_buf(), 1 << 20, 1024);
        fill(&mut s);
        let path = s.spill_path().unwrap().to_path_buf();
        let mut disk = fs::read(&path).unwrap();
        let (first, rest) = disk.split_at_mut(PAGE_DISK);
        first.swap_with_slice(&mut rest[..PAGE_DISK]);
        fs::write(&path, &disk).unwrap();
        assert!(read_all(&mut s).is_err());

        // A page from ANOTHER scratch file (other key and file id) is refused.
        let mut other = ArchiveScratch::with_threshold(tmp.path().to_path_buf(), 1 << 20, 1024);
        fill(&mut other);
        let foreign = fs::read(other.spill_path().unwrap()).unwrap();
        let mut disk = fs::read(&path).unwrap();
        disk[..PAGE_DISK].copy_from_slice(&foreign[..PAGE_DISK]);
        fs::write(&path, &disk).unwrap();
        assert!(read_all(&mut s).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn spill_file_is_private_to_the_app() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mut s = ArchiveScratch::with_threshold(tmp.path().to_path_buf(), 1 << 20, 8);
        s.write_all(b"spill past eight bytes").unwrap();
        let mode = fs::metadata(s.spill_path().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn stale_cleanup_removes_only_our_scratch_files() {
        let tmp = tempfile::tempdir().unwrap();
        let ours = tmp.path().join(".pyxis-arch-00112233.tmp");
        let keep = [
            tmp.path().join("vault.pxc"),
            tmp.path().join(".pyxis-arch-unfinished"),
            tmp.path().join("photo.tmp"),
        ];
        fs::write(&ours, b"stale").unwrap();
        for k in &keep {
            fs::write(k, b"keep").unwrap();
        }
        cleanup_stale_scratch_files(tmp.path());
        assert!(!ours.exists());
        for k in &keep {
            assert!(k.exists(), "{}", k.display());
        }
        // A missing folder is not an error.
        cleanup_stale_scratch_files(&tmp.path().join("missing"));
    }

    #[test]
    fn failed_load_page_wipes_cached_page_and_clears_index() {
        let tmp = tempfile::tempdir().unwrap();
        let mut s = ArchiveScratch::with_threshold(tmp.path().to_path_buf(), 1 << 20, 1024);
        // Write 2 pages so page 0 is flushed to disk while page 1 stays cached.
        s.write_all(&vec![0xAAu8; PAGE_PLAIN]).unwrap();
        s.write_all(&vec![0xBBu8; PAGE_PLAIN]).unwrap();
        s.flush().unwrap();

        let path = s.spill_path().unwrap().to_path_buf();
        let mut disk = fs::read(&path).unwrap();
        disk[NONCE_LEN + 10] ^= 0xFF; // tamper page 0
        fs::write(&path, &disk).unwrap();

        s.seek(SeekFrom::Start(0)).unwrap();
        let mut out = [0u8; 16];
        let err = s.read(&mut out).unwrap_err();
        assert!(err.to_string().contains("authentication"), "{err}");

        let ScratchInner::Spilled(spill) = &s.inner else {
            panic!("expected spilled scratch");
        };
        assert_eq!(spill.cached_idx, None);
        assert!(
            spill.cached_page.iter().all(|&b| b == 0),
            "cached_page must be zeroed after a failed decrypt"
        );
    }
}
