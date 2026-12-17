//! Streams one extracted archive member straight into a new vault entry.
//!
//! The member is written into container pages as it is decompressed (see
//! `pyxis_core::container::Container::stream_begin`): no staging copy in RAM
//! or in encrypted scratch, and no size needed up front. Nothing is visible
//! in the vault until [`VaultEntryWriter::finish`] commits it. Dropping the
//! writer unfinished (error, cancel, a failed checksum, a panic) aborts the
//! stream and releases its pages. A lock or crash drops the container itself,
//! and its pages were never saved as used.

use crate::{AppError, Session};
use pyxis_core::container::StreamId;
use pyxis_core::vault::EntryId;
use std::io::{self, Write};
use std::sync::Arc;

/// A `Write` into one pending vault entry. No `Debug`: it is a channel for
/// decrypted bytes.
pub struct VaultEntryWriter {
    session: Arc<Session>,
    sid: Option<StreamId>,
    error: Option<AppError>,
}

impl VaultEntryWriter {
    /// Starts a new entry called `name`. With `replace`, that existing file
    /// at `name` is swapped out by the same commit that adds this one.
    pub fn begin(
        session: Arc<Session>,
        name: &str,
        replace: Option<&EntryId>,
    ) -> Result<Self, AppError> {
        let sid = session.container_stream_begin(name, replace)?;
        Ok(Self {
            session,
            sid: Some(sid),
            error: None,
        })
    }

    /// Publishes the entry. On error nothing was added (or replaced).
    pub fn finish(mut self) -> Result<EntryId, AppError> {
        if let Some(err) = self.error.take() {
            return Err(err);
        }
        let sid = self
            .sid
            .take()
            .ok_or_else(|| AppError::from("This file was already closed."))?;
        self.session.container_stream_finish(sid)
    }

    /// The vault error that made a `write` fail, if any (as opposed to an
    /// error from the archive being read).
    pub fn take_error(&mut self) -> Option<AppError> {
        self.error.take()
    }
}

impl Write for VaultEntryWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(sid) = self.sid else {
            return Err(io::Error::other("This file was already closed."));
        };
        match self.session.container_stream_write(sid, buf) {
            Ok(()) => Ok(buf.len()),
            Err(err) => {
                // The container aborted the stream already.
                self.sid = None;
                let msg = err.message.clone();
                self.error = Some(err);
                Err(io::Error::other(msg))
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for VaultEntryWriter {
    fn drop(&mut self) {
        if let Some(sid) = self.sid.take() {
            self.session.container_stream_abort(sid);
        }
    }
}
