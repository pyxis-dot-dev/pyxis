//! `Read + Seek` over one file's extents, straight from the sector source.

use crate::dvd::shift_timestamps;
use crate::{DiscEntry, DiscError, EntryKind, Extent, SECTOR_SIZE, SectorSource};
use std::io::{self, Read, Seek, SeekFrom};
use zeroize::Zeroizing;

/// Sectors read per refill (64 KiB, like the vault entry reader).
const BUF_SECTORS: usize = 32;

/// Reads one file of an image. Decrypted bytes live only in a 64 KiB
/// `Zeroizing` buffer; nothing is copied anywhere else. [`crate::open_title`]
/// returns one over the sectors of a DVD title.
pub struct MemberReader<S: SectorSource> {
    src: S,
    extents: Vec<Extent>,
    /// Timestamp shift of each extent (DVD titles), or empty for a file.
    shifts: Vec<u64>,
    /// Member offset where each extent starts.
    starts: Vec<u64>,
    size: u64,
    pos: u64,
    buf: Zeroizing<Vec<u8>>,
    /// Member offset of `buf[0]`.
    buf_start: u64,
    buf_len: usize,
}

impl<S: SectorSource> MemberReader<S> {
    /// Opens `entry` (a file from [`crate::inspect`] on the same image).
    /// Extents are checked again against `src`, so a reader can never ask
    /// past the image even if `entry` came from somewhere else.
    pub fn new(src: S, entry: &DiscEntry) -> Result<Self, DiscError> {
        if entry.kind != EntryKind::File {
            return Err(DiscError::Unsupported("folders have no data"));
        }
        if entry.zisofs {
            return Err(DiscError::Unsupported("zisofs-compressed files"));
        }
        let reader = Self::from_extents(src, entry.extents.clone(), Vec::new())?;
        if reader.size != entry.size {
            return Err(DiscError::Malformed("file size"));
        }
        Ok(reader)
    }

    /// Reads `extents` one after the other. `shifts` is empty, or says for
    /// each extent how far to move the timestamps of the DVD packs in it.
    pub(crate) fn from_extents(
        src: S,
        extents: Vec<Extent>,
        shifts: Vec<u64>,
    ) -> Result<Self, DiscError> {
        let sectors = src.sector_count();
        let mut starts = Vec::with_capacity(extents.len());
        let mut at = 0u64;
        for e in &extents {
            let end = e.lba.checked_add(e.len.div_ceil(SECTOR_SIZE as u64));
            if e.len == 0 || end.is_none_or(|end| end > sectors) {
                return Err(DiscError::Malformed("file extent outside the image"));
            }
            starts.push(at);
            at = at
                .checked_add(e.len)
                .ok_or(DiscError::Malformed("file size"))?;
        }
        Ok(Self {
            src,
            extents,
            shifts,
            starts,
            size: at,
            pos: 0,
            buf: Zeroizing::new(vec![0u8; BUF_SECTORS * SECTOR_SIZE]),
            buf_start: 0,
            buf_len: 0,
        })
    }

    pub fn len(&self) -> u64 {
        self.size
    }

    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Loads the sectors holding `self.pos` (which is `< self.size`).
    fn refill(&mut self) -> io::Result<()> {
        let i = self.starts.partition_point(|&s| s <= self.pos) - 1;
        let e = self.extents[i];
        let within = self.pos - self.starts[i];
        let first = within / SECTOR_SIZE as u64;
        let sector_bytes = first * SECTOR_SIZE as u64;
        let left_in_extent = e.len - sector_bytes;
        let count = left_in_extent
            .div_ceil(SECTOR_SIZE as u64)
            .min(BUF_SECTORS as u64) as usize;
        self.buf_len = 0;
        self.src
            .read_sectors(e.lba + first, &mut self.buf[..count * SECTOR_SIZE])?;
        if let Some(&shift) = self.shifts.get(i).filter(|&&s| s != 0) {
            for sector in self.buf.as_chunks_mut::<SECTOR_SIZE>().0[..count].iter_mut() {
                shift_timestamps(sector, shift);
            }
        }
        self.buf_start = self.starts[i] + sector_bytes;
        self.buf_len = left_in_extent.min((count * SECTOR_SIZE) as u64) as usize;
        Ok(())
    }
}

impl<S: SectorSource> Read for MemberReader<S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.pos >= self.size {
            return Ok(0);
        }
        let buf_end = self.buf_start + self.buf_len as u64;
        if self.buf_len == 0 || self.pos < self.buf_start || self.pos >= buf_end {
            self.refill()?;
        }
        let offset = (self.pos - self.buf_start) as usize;
        let take = out.len().min(self.buf_len - offset);
        out[..take].copy_from_slice(&self.buf[offset..offset + take]);
        self.pos += take as u64;
        Ok(take)
    }
}

impl<S: SectorSource> Seek for MemberReader<S> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::End(d) => i128::from(self.size) + i128::from(d),
            SeekFrom::Current(d) => i128::from(self.pos) + i128::from(d),
        };
        self.pos = u64::try_from(target).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before the start of the file",
            )
        })?;
        Ok(self.pos)
    }
}
