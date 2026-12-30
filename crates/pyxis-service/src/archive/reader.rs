//! Seekable, zero-disk-temp reader streaming directly from encrypted `vault.pxc` pages.

use super::progress::ByteProgress;
use crate::{AppError, Session};
use pyxis_core::problem::Problem;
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
/// Decrypted bytes exist only in a 64 KiB `Zeroizing` buffer in RAM (one vault
/// page with [`Self::with_page_window`]), and every refill checks both vault
/// lock (`session.closed`) and cooperative cancellation.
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
    progress: Option<Arc<ByteProgress>>,
    /// Bytes decrypted per refill.
    window: usize,
    /// Start every refill at a multiple of `window`.
    aligned: bool,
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
            progress: None,
            window: READ_AHEAD_BYTES,
            aligned: false,
        }
    }

    /// Decrypts one whole vault page (`page_room` payload bytes) per refill.
    /// The vault can only decrypt whole pages, so a player's many small
    /// reads would otherwise decrypt the same page again and again.
    pub fn with_page_window(mut self, page_room: usize) -> Self {
        self.window = page_room.max(1);
        self.aligned = true;
        self
    }

    /// Reports progress after every refill. `progress` should count the
    /// same bytes as this reader's `bytes_read` counter.
    pub fn with_progress(mut self, progress: Arc<ByteProgress>) -> Self {
        self.progress = Some(progress);
        self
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
            return Err(io::Error::new(CANCELLED, "Cancelled."));
        }
        Ok(())
    }

    fn refill(&mut self) -> io::Result<usize> {
        self.check_active()?;
        if self.pos >= self.size {
            self.buf_len = 0;
            return Ok(0);
        }
        let start = if self.aligned {
            self.pos - self.pos % self.window as u64
        } else {
            self.pos
        };
        let want = (self.size - start).min(self.window as u64);
        let mut chunk = self
            .session
            .container_read_range(&self.id, start, want)
            .map_err(|e| io::Error::new(error_kind(&e), e.message))?;
        self.check_active()?;
        let got = chunk.len();
        self.buf_start = start;
        self.buf_len = got;
        // Move the decrypted Vec out of its wrapper (which then wipes
        // only its now-empty replacement): no plaintext copy.
        *self.buf = std::mem::take(&mut *chunk);
        self.bytes_read.fetch_add(got as u64, Ordering::Relaxed);
        if let Some(progress) = &self.progress {
            progress.tick();
        }
        Ok(got)
    }
}

/// The kind of error that a read or write ends with after Cancel. Not
/// `Interrupted`, although it fits: `read_exact`, `write_all` and `io::copy`
/// then try again until it works, which it never does.
pub(crate) const CANCELLED: io::ErrorKind = io::ErrorKind::ConnectionAborted;

/// So whoever gets the error can still tell a vault that can't be reached from
/// a damaged file.
fn error_kind(e: &AppError) -> io::ErrorKind {
    if e.code == Problem::Unreachable.code() {
        io::ErrorKind::HostUnreachable
    } else {
        io::ErrorKind::Other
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

#[cfg(test)]
mod tests {
    use super::*;
    use pyxis_core::container::Container;
    use pyxis_core::vault::Algorithm;
    use std::io::Cursor;

    fn reader_over(data: &[u8]) -> (tempfile::TempDir, Arc<Session>, VaultEntryReader) {
        let dir = tempfile::tempdir().unwrap();
        let (_h, key, lock, container) =
            Container::create_for_tests(dir.path(), b"testpass1", Algorithm::DEFAULT, 4096, 64)
                .unwrap();
        let session = Arc::new(Session::new(dir.path().to_path_buf(), key, lock, container));
        let id = session
            .container_add_from_reader("a.bin", data.len() as u64, &mut Cursor::new(data))
            .unwrap();
        let reader = VaultEntryReader::new(
            Arc::clone(&session),
            id,
            data.len() as u64,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
        );
        (dir, session, reader)
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn streams_seeks_and_counts_bytes_read() {
        let data = pattern(READ_AHEAD_BYTES * 2 + 1234);
        let (_dir, _session, mut r) = reader_over(&data);
        assert_eq!(r.len(), data.len() as u64);
        let mut all = Vec::new();
        r.read_to_end(&mut all).unwrap();
        assert_eq!(all, data);
        assert_eq!(r.bytes_read.load(Ordering::Relaxed), data.len() as u64);

        // Seek backwards across the read-ahead window, then from the end.
        r.seek(SeekFrom::Start(10)).unwrap();
        let mut ten = [0u8; 10];
        r.read_exact(&mut ten).unwrap();
        assert_eq!(&ten, &data[10..20]);
        assert_eq!(r.seek(SeekFrom::End(-4)).unwrap(), data.len() as u64 - 4);
        let mut tail = Vec::new();
        r.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, &data[data.len() - 4..]);

        // Before the start is an error; past the end is EOF, never a panic.
        let err = r
            .seek(SeekFrom::Current(-(data.len() as i64) - 1))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        r.seek(SeekFrom::Start(u64::MAX)).unwrap();
        assert_eq!(r.read(&mut [0u8; 8]).unwrap(), 0);
    }

    #[test]
    fn a_page_window_decrypts_each_page_once() {
        let data = pattern(50_000);
        let (_dir, session, r) = reader_over(&data);
        let room = session.payload_per_page().unwrap() as usize;
        let mut r = r.with_page_window(room);
        let mut out = Vec::new();
        let mut small = [0u8; 100];
        loop {
            let n = r.read(&mut small).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&small[..n]);
        }
        assert_eq!(out, data);
        // Small reads, but no page was decrypted twice.
        assert_eq!(r.bytes_read.load(Ordering::Relaxed), data.len() as u64);

        // Back inside the page already held: nothing new is decrypted.
        let last_page = (data.len() - 1) / room * room;
        r.seek(SeekFrom::Start(last_page as u64)).unwrap();
        r.read_exact(&mut small[..10]).unwrap();
        assert_eq!(small[..10], data[last_page..last_page + 10]);
        assert_eq!(r.bytes_read.load(Ordering::Relaxed), data.len() as u64);
    }

    #[test]
    fn lock_and_cancel_stop_reads_and_seeks_mid_stream() {
        let data = pattern(READ_AHEAD_BYTES * 2);
        let (_dir, session, mut r) = reader_over(&data);
        let mut first = [0u8; 16];
        r.read_exact(&mut first).unwrap();

        // Cancel: even bytes already decrypted in the window are refused.
        r.cancel.store(true, Ordering::SeqCst);
        assert_eq!(r.read(&mut first).unwrap_err().kind(), CANCELLED);
        assert_eq!(r.seek(SeekFrom::Start(0)).unwrap_err().kind(), CANCELLED);
        // `Interrupted` would make this try again, for ever.
        assert_eq!(r.read_exact(&mut first).unwrap_err().kind(), CANCELLED);
        assert_eq!(
            io::copy(&mut r, &mut io::sink()).unwrap_err().kind(),
            CANCELLED
        );
        r.cancel.store(false, Ordering::SeqCst);
        r.read_exact(&mut first).unwrap();

        // Lock wins over everything.
        session.close();
        assert_eq!(
            r.read(&mut first).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            r.seek(SeekFrom::Start(0)).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
