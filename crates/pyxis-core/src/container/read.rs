//! Reading what files contain from the pages of a container.

use super::{
    Ahead, ContainerError, Disk, IndexEntry, KIND_DATA, KIND_INDEX, KIND_THUMB, MAX_INDEX_BYTES,
    PageRef, data_room, open_page,
};
use crate::vault::{ContainerParams, EntryId, VaultKey};
use std::io::{self, Read};
use zeroize::Zeroizing;

/// The open files of a container and what is needed to decrypt its pages.
#[derive(Clone, Copy)]
pub(crate) struct PageSource<'a> {
    pub(crate) disk: &'a Disk,
    pub(crate) key: &'a VaultKey,
    pub(crate) params: &'a ContainerParams,
}

impl<'a> PageSource<'a> {
    fn open(
        &self,
        page: &PageRef,
        ahead: Ahead<'_>,
        kind: u8,
    ) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
        let open = || {
            let env = self.disk.read_page(self.params.page_size, page, ahead)?;
            let (loc, instance) = (page.index, &page.instance);
            open_page(self.key, self.params, kind, loc, instance, &env)
        };
        match open() {
            Err(ContainerError::Unreachable) => Err(ContainerError::Unreachable),
            Err(_) if self.disk.forget(page) => open(),
            result => result,
        }
    }

    /// The bytes of the index on these pages.
    pub(crate) fn index_blob(
        &self,
        pages: &[PageRef],
    ) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
        let mut blob = Zeroizing::new(Vec::new());
        for (want_seq, page) in pages.iter().enumerate() {
            let ahead = Ahead::of(pages, want_seq, pages.len());
            let plain = self.open(page, ahead, KIND_INDEX)?;
            if plain.len() < 9 || plain[0] != KIND_INDEX {
                return Err(ContainerError::Damaged("index page has the wrong kind"));
            }
            // The length check above pins these fields; map_err keeps any
            // (unreachable) conversion failure an error, not a panic.
            let seq = u32::from_le_bytes(
                plain[1..5]
                    .try_into()
                    .map_err(|_| ContainerError::Damaged("index page is truncated"))?,
            ) as usize;
            if seq != want_seq {
                return Err(ContainerError::Damaged("index pages are out of order"));
            }
            let n = u32::from_le_bytes(
                plain[5..9]
                    .try_into()
                    .map_err(|_| ContainerError::Damaged("index page is truncated"))?,
            ) as usize;
            if 9 + n > plain.len() {
                return Err(ContainerError::Damaged("index page length is out of range"));
            }
            blob.extend_from_slice(&plain[9..9 + n]);
            if blob.len() > MAX_INDEX_BYTES {
                return Err(ContainerError::Damaged("index is larger than allowed"));
            }
        }
        Ok(blob)
    }

    /// A data or thumbnail page: the entry it was written for, where in the
    /// file its bytes belong, and the bytes.
    pub(crate) fn page(
        &self,
        pref: &PageRef,
        kind: u8,
    ) -> Result<(EntryId, u64, Zeroizing<Vec<u8>>), ContainerError> {
        self.page_before(pref, Ahead::NOTHING, kind)
    }

    /// [`page`](Self::page) `i` of these, when everything before page `end`
    /// is going to be read.
    pub(crate) fn nth_page(
        &self,
        pages: &[PageRef],
        i: usize,
        end: usize,
        kind: u8,
    ) -> Result<(EntryId, u64, Zeroizing<Vec<u8>>), ContainerError> {
        self.page_before(&pages[i], Ahead::of(pages, i, end), kind)
    }

    fn page_before(
        &self,
        pref: &PageRef,
        ahead: Ahead<'_>,
        kind: u8,
    ) -> Result<(EntryId, u64, Zeroizing<Vec<u8>>), ContainerError> {
        let plain = self.open(pref, ahead, kind)?;
        if plain.len() < 29 || plain[0] != kind {
            return Err(ContainerError::Damaged("data page has the wrong kind"));
        }
        // The length check above pins these fields; map_err keeps any
        // (unreachable) conversion failure an error, not a panic.
        let id: EntryId = plain[1..17]
            .try_into()
            .map_err(|_| ContainerError::Damaged("data page is truncated"))?;
        let offset = u64::from_le_bytes(
            plain[17..25]
                .try_into()
                .map_err(|_| ContainerError::Damaged("data page is truncated"))?,
        );
        let n = u32::from_le_bytes(
            plain[25..29]
                .try_into()
                .map_err(|_| ContainerError::Damaged("data page is truncated"))?,
        ) as usize;
        if 29 + n > plain.len() {
            return Err(ContainerError::Damaged("data page length is out of range"));
        }
        Ok((id, offset, Zeroizing::new(plain[29..29 + n].to_vec())))
    }

    pub(crate) fn thumbnail(
        &self,
        entry: &IndexEntry,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ContainerError> {
        if entry.thumb_pages.is_empty() {
            return Ok(None);
        }
        let size = u64::from(entry.thumb_size);
        let room = data_room(self.params.page_size) as u64;
        let mut out = Zeroizing::new(Vec::with_capacity(size as usize));
        let pages = &entry.thumb_pages;
        for i in 0..pages.len() {
            let (id, offset, chunk) = self.nth_page(pages, i, pages.len(), KIND_THUMB)?;
            if id != *entry.pages_id() {
                return Err(ContainerError::Damaged(
                    "thumbnail page belongs to another file",
                ));
            }
            if offset != i as u64 * room {
                return Err(ContainerError::Damaged("thumbnail page offset is wrong"));
            }
            out.extend_from_slice(&chunk);
            if out.len() as u64 > size {
                return Err(ContainerError::Damaged(
                    "thumbnail is larger than the index says",
                ));
            }
        }
        if out.len() as u64 != size {
            return Err(ContainerError::Damaged(
                "thumbnail length does not match the index",
            ));
        }
        Ok(Some(out))
    }

    /// The first `size` bytes of a file.
    pub(crate) fn reader(self, entry: &'a IndexEntry, size: u64) -> PageReader<'a> {
        PageReader {
            source: self,
            entry,
            size,
            page: 0,
            buf: Zeroizing::new(Vec::new()),
            buf_off: 0,
            delivered: 0,
        }
    }
}

/// Streams the authenticated contents of a file. What goes wrong comes as an
/// `io::Error` with the [`ContainerError`] in it.
pub(crate) struct PageReader<'a> {
    source: PageSource<'a>,
    entry: &'a IndexEntry,
    size: u64,
    page: usize,
    buf: Zeroizing<Vec<u8>>,
    buf_off: usize,
    delivered: u64,
}

impl PageReader<'_> {
    fn fill(&mut self) -> Result<(), ContainerError> {
        self.buf.clear();
        self.buf_off = 0;
        if self.delivered >= self.size {
            return Ok(());
        }
        let Some(pref) = self.entry.pages.get(self.page) else {
            return Err(ContainerError::Damaged(
                "file data ended before the authenticated length",
            ));
        };
        let room = data_room(self.source.params.page_size) as u64;
        let (id, offset, chunk) = self.source.page(pref, KIND_DATA)?;
        if id != *self.entry.pages_id() {
            return Err(ContainerError::Damaged("data page belongs to another file"));
        }
        if offset != self.page as u64 * room {
            return Err(ContainerError::Damaged(
                "data page offset does not match its position",
            ));
        }
        let remain = self.size - self.delivered;
        let take = chunk.len().min(remain as usize);
        self.buf.extend_from_slice(&chunk[..take]);
        self.page += 1;
        Ok(())
    }
}

impl Read for PageReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.delivered >= self.size {
            return Ok(0);
        }
        if self.buf_off >= self.buf.len() {
            self.fill().map_err(io::Error::other)?;
            if self.buf.is_empty() {
                return Ok(0);
            }
        }
        let n = (self.buf.len() - self.buf_off).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.buf_off..self.buf_off + n]);
        self.buf_off += n;
        self.delivered += n as u64;
        Ok(n)
    }
}
