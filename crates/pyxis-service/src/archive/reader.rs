//! Seekable, zero-disk-temp reader streaming directly from encrypted `vault.pxc` pages.

use crate::Session;
use pyxis_core::vault::EntryId;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use zeroize::Zeroizing;

/// Size of the per-reader decrypted read-ahead window (64 KiB).
const READ_AHEAD_BYTES: usize = 64 * 1024;

/// A `Read + Seek + Send + 'static` adapter over an authenticated entry inside
/// an unlocked Pyxis container vault.
///
/// Decrypted bytes exist only in a 64 KiB `Zeroizing` buffer in RAM, and every
/// refill checks both vault lock (`session.closed`) and cooperative cancellation.
pub struct VaultEntryReader {
    session: Arc<Session>,
    id: EntryId,
    size: u64,
    pos: u64,
    cancel: Arc<AtomicBool>,
    buf: Zeroizing<Vec<u8>>,
    buf_start: u64,
    buf_len: usize,
    bytes_read: Arc<AtomicU64>,
}

impl VaultEntryReader {
    pub fn new(
        session: Arc<Session>,
        id: EntryId,
        size: u64,
        cancel: Arc<AtomicBool>,
        bytes_read: Arc<AtomicU64>,
    ) -> Self {
        Self {
            session,
            id,
            size,
            pos: 0,
            cancel,
            buf: Zeroizing::new(Vec::new()),
            buf_start: 0,
            buf_len: 0,
            bytes_read,
        }
    }

    pub fn len(&self) -> u64 {
        self.size
    }

    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    fn check_active(&self) -> io::Result<()> {
        if self.session.closed.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Vault was locked.",
            ));
        }
        if self.cancel.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled."));
        }
        Ok(())
    }

    fn refill(&mut self) -> io::Result<usize> {
        self.check_active()?;
        if self.pos >= self.size {
            self.buf_len = 0;
            return Ok(0);
        }
        let want = (self.size - self.pos).min(READ_AHEAD_BYTES as u64);
        let chunk = self
            .session
            .container_read_range(&self.id, self.pos, want)
            .map_err(|e| io::Error::other(e.message))?;
        self.check_active()?;
        let got = chunk.len();
        self.buf_start = self.pos;
        self.buf_len = got;
        *self.buf = chunk;
        self.bytes_read.fetch_add(got as u64, Ordering::Relaxed);
        Ok(got)
    }
}

impl Read for VaultEntryReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        self.check_active()?;
        if self.pos >= self.size {
            return Ok(0);
        }

        let buf_end = self.buf_start.saturating_add(self.buf_len as u64);
        if self.buf_len == 0 || self.pos < self.buf_start || self.pos >= buf_end {
            let got = self.refill()?;
            if got == 0 {
                return Ok(0);
            }
        }

        let offset = (self.pos - self.buf_start) as usize;
        let available = self.buf_len.saturating_sub(offset);
        let take = out.len().min(available);
        out[..take].copy_from_slice(&self.buf[offset..offset + take]);
        self.pos = self.pos.saturating_add(take as u64);
        Ok(take)
    }
}

impl Seek for VaultEntryReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.check_active()?;
        let target: i128 = match pos {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::End(delta) => i128::from(self.size) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Cannot seek before start of vault entry.",
            ));
        }
        let target_u64 = u64::try_from(target)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Seek offset overflow."))?;
        self.pos = target_u64;
        Ok(self.pos)
    }
}
