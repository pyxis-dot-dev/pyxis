//! Writing one file into the container a piece at a time, when its length is
//! not known up front (an archive member being decompressed).
//!
//! [`Container::add_from_reader`] needs the size first and holds `&mut self`
//! for the whole write. A stream instead takes pages one at a time across
//! many short calls, so the caller can release its lock between pieces (for
//! example to read the archive it is extracting from the same container).
//!
//! Crash and lock safety: a stream's pages are marked used in the live
//! free-map, so no other write can allocate them, but every superblock
//! written while the stream is open saves them as free (see
//! [`Streams::saved_free_map`]). Nothing on disk refers to them until the
//! stream's own commit, which publishes the entry and its pages in one
//! copy-on-write superblock write, like any other add. A crash, a lock, or a
//! dropped container before that commit leaves them as ordinary free pages
//! holding page ciphertext, the same as a failed [`Container::add`]. Only
//! ciphertext reaches `vault.pxc`; the unwritten tail of a page is kept in a
//! `Zeroizing` buffer in RAM.

use super::{
    Container, ContainerError, EntryKind, INDEX_VERSION, IndexEntry, KIND_DATA, LogicalIndex,
    MAX_INDEX_BYTES, PageRef, alloc_pages, alloc_unique_id, bit_set, check_lock, data_room,
    encode_index, encoded_index_byte_len, index_room, pages_for_bytes,
};
use crate::store::VaultLock;
use crate::vault::{EntryId, clean_entry_path};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use zeroize::{Zeroize, Zeroizing};

/// A file being written into one open [`Container`] with
/// [`Container::stream_begin`]. It names nothing in any other container:
/// once the container is dropped (lock, rekey, reopen), every call with it
/// fails with [`ContainerError::NotFound`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamId(u64);

/// One open stream. No `Debug`: it holds a file name and plaintext.
pub(crate) struct PendingStream {
    id: EntryId,
    name: String,
    /// A file this one replaces in the same commit (a "replace" conflict).
    replace: Option<EntryId>,
    pages: Vec<PageRef>,
    /// Bytes already sealed into `pages`.
    sealed: u64,
    /// Bytes not yet sealed: always shorter than one page's room.
    buf: Zeroizing<Vec<u8>>,
    /// Encoded index length without this file, and the generation it was
    /// measured at (so a long stream does not re-measure every page).
    base_index: Option<(u64, usize)>,
}

#[derive(Default)]
pub(crate) struct Streams {
    next: u64,
    open: BTreeMap<u64, PendingStream>,
}

impl Streams {
    /// The free-map to save in a superblock: the live map with every open
    /// stream's pages shown as free, because no saved root refers to them.
    pub(crate) fn saved_free_map<'a>(&self, live: &'a [u8]) -> Cow<'a, [u8]> {
        if self.open.values().all(|s| s.pages.is_empty()) {
            return Cow::Borrowed(live);
        }
        let mut map = live.to_vec();
        for page in self.open.values().flat_map(|s| &s.pages) {
            if (page.index as usize) / 8 < map.len() {
                bit_set(&mut map, page.index, true);
            }
        }
        Cow::Owned(map)
    }
}

impl Container {
    /// True while a stream is open (started and not yet finished or
    /// aborted). Compaction is refused meanwhile.
    pub fn has_open_streams(&self) -> bool {
        !self.streams.open.is_empty()
    }

    /// Starts writing a new file called `name` whose length is not known
    /// yet. Feed it with [`stream_write`](Self::stream_write), then publish
    /// it with [`stream_finish`](Self::stream_finish) or drop it with
    /// [`stream_abort`](Self::stream_abort).
    ///
    /// With `replace`, that existing file (which must be at `name`) is
    /// removed by the same commit that adds the new one, so a failed or
    /// cancelled stream never loses it.
    pub fn stream_begin(
        &mut self,
        lock: &VaultLock,
        name: &str,
        replace: Option<&EntryId>,
    ) -> Result<StreamId, ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        if data_room(self.params.page_size) == 0 {
            return Err(ContainerError::InvalidInput("page size is too small"));
        }
        let name = self.check_stream_name(name, replace)?;
        for other in self.streams.open.values() {
            if other.name == name || crate::ops::parent(&name) == other.name {
                return Err(ContainerError::NameTaken(name));
            }
            if replace.is_some() && other.replace.as_ref() == replace {
                return Err(ContainerError::InvalidInput(
                    "that file is already being replaced",
                ));
            }
        }
        let used: HashSet<EntryId> = self.streams.open.values().map(|s| s.id).collect();
        let id = alloc_unique_id(&self.index.by_id, &used)?;
        let key = self.streams.next;
        self.streams.next = key
            .checked_add(1)
            .ok_or(ContainerError::InvalidInput("too many streams"))?;
        self.streams.open.insert(
            key,
            PendingStream {
                id,
                name,
                replace: replace.copied(),
                pages: Vec::new(),
                sealed: 0,
                buf: Zeroizing::new(Vec::new()),
                base_index: None,
            },
        );
        Ok(StreamId(key))
    }

    /// Appends `data` to an open stream, sealing each page as it fills. On
    /// any error the stream is aborted (its pages are released).
    pub fn stream_write(
        &mut self,
        lock: &VaultLock,
        sid: StreamId,
        data: &[u8],
    ) -> Result<(), ContainerError> {
        let result =
            check_lock(lock, &self.dir).and_then(|()| self.stream_write_inner(lock, sid, data));
        if result.is_err() {
            self.stream_abort(sid);
        }
        result
    }

    /// Seals the last partial page and publishes the file in one commit
    /// (removing the file it replaces, if any). On any error the stream is
    /// aborted and the vault is unchanged.
    pub fn stream_finish(
        &mut self,
        lock: &VaultLock,
        sid: StreamId,
    ) -> Result<EntryId, ContainerError> {
        let result = check_lock(lock, &self.dir).and_then(|()| self.stream_finish_inner(lock, sid));
        if result.is_err() {
            self.stream_abort(sid);
        }
        result
    }

    /// Drops an open stream: its pages are free again and its unsealed
    /// bytes are wiped. Nothing on disk changes. Unknown ids are ignored.
    pub fn stream_abort(&mut self, sid: StreamId) {
        if let Some(stream) = self.streams.open.remove(&sid.0) {
            self.release_pages(&stream.pages);
        }
    }

    fn release_pages(&mut self, pages: &[PageRef]) {
        for page in pages {
            if page.index < self.params.page_count {
                bit_set(&mut self.free, page.index, true);
            }
        }
    }

    /// The cleaned name, refused if it is taken (except by `replace`) or a
    /// file sits where one of its parent folders would be.
    fn check_stream_name(
        &self,
        raw_name: &str,
        replace: Option<&EntryId>,
    ) -> Result<String, ContainerError> {
        let name = clean_entry_path(raw_name)
            .ok_or(ContainerError::InvalidInput("that name is not a safe path"))?;
        if let Some(rid) = replace {
            let old = self.lookup(rid)?;
            if old.kind != EntryKind::File || old.name != name {
                return Err(ContainerError::InvalidInput(
                    "the file to replace is not at that name",
                ));
            }
        }
        if self
            .index
            .entries
            .iter()
            .any(|e| e.name == name && Some(&e.id) != replace)
        {
            return Err(ContainerError::NameTaken(name));
        }
        let mut parent = crate::ops::parent(&name);
        while !parent.is_empty() {
            if self
                .index
                .entries
                .iter()
                .any(|e| e.name == parent && e.kind == EntryKind::File)
            {
                return Err(ContainerError::NameTaken(parent.to_owned()));
            }
            parent = crate::ops::parent(parent);
        }
        Ok(name)
    }

    fn stream_mut(&mut self, sid: StreamId) -> Result<&mut PendingStream, ContainerError> {
        self.streams
            .open
            .get_mut(&sid.0)
            .ok_or(ContainerError::NotFound)
    }

    fn stream_write_inner(
        &mut self,
        lock: &VaultLock,
        sid: StreamId,
        mut data: &[u8],
    ) -> Result<(), ContainerError> {
        let room = data_room(self.params.page_size);
        while !data.is_empty() {
            let stream = self.stream_mut(sid)?;
            if stream.buf.capacity() < room {
                // Reserved once, never outgrown: a reallocation would leave
                // an unwiped copy of the plaintext behind.
                let len = stream.buf.len();
                stream.buf.reserve_exact(room - len);
            }
            let take = (room - stream.buf.len()).min(data.len());
            stream.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if stream.buf.len() == room {
                self.seal_stream_page(lock, sid)?;
            }
        }
        Ok(())
    }

    /// Encoded index length without the stream's own entry, re-measured
    /// only when another commit has changed the index.
    fn stream_base_index(&mut self, sid: StreamId) -> Result<usize, ContainerError> {
        let generation = self.generation;
        if let Some((g, bytes)) = self.stream_mut(sid)?.base_index
            && g == generation
        {
            return Ok(bytes);
        }
        let tags_len = self
            .index
            .tags
            .encode_plain()
            .map_err(ContainerError::Tag)?
            .len();
        let bytes = encoded_index_byte_len(&self.index.entries, tags_len)?;
        self.stream_mut(sid)?.base_index = Some((generation, bytes));
        Ok(bytes)
    }

    /// Seals the stream's buffered bytes (one page's room, or less for the
    /// last page) into a newly allocated page, growing the container first
    /// if that page and the index rewrite after it would not fit.
    fn seal_stream_page(&mut self, lock: &VaultLock, sid: StreamId) -> Result<(), ContainerError> {
        let base = self.stream_base_index(sid)?;
        let stream = self.stream_mut(sid)?;
        let pages_after = stream.pages.len().saturating_add(1);
        let index_bytes = base
            .saturating_add(43)
            .saturating_add(stream.name.len())
            .saturating_add(pages_after.saturating_mul(20));
        if index_bytes > MAX_INDEX_BYTES {
            return Err(ContainerError::InvalidInput(
                "the container directory is too large",
            ));
        }
        let n_index =
            pages_for_bytes(index_room(self.params.page_size) as u32, index_bytes as u64)?;
        self.ensure_capacity(lock, n_index.saturating_add(1), n_index, 0)?;
        self.check_file()?;

        let page = alloc_pages(&mut self.free, self.params.page_count, 1, &self.pinned)?[0];
        let stream = self.stream_mut(sid)?;
        let id = stream.id;
        let offset = stream.sealed;
        let mut buf = std::mem::take(&mut stream.buf);
        let len = buf.len() as u64;
        let written = self.write_data_page(KIND_DATA, page, &id, offset, &buf);
        // Wipe and keep the same allocation for the next page.
        buf.zeroize();
        let stream = self.stream_mut(sid)?;
        stream.buf = buf;
        match written {
            Ok(pref) => {
                stream.pages.push(pref);
                stream.sealed = offset
                    .checked_add(len)
                    .ok_or(ContainerError::InvalidInput("that file is too large"))?;
                Ok(())
            }
            Err(e) => {
                bit_set(&mut self.free, page, true);
                Err(e)
            }
        }
    }

    fn stream_finish_inner(
        &mut self,
        lock: &VaultLock,
        sid: StreamId,
    ) -> Result<EntryId, ContainerError> {
        self.ensure_can_commit()?;
        if !self.stream_mut(sid)?.buf.is_empty() {
            self.seal_stream_page(lock, sid)?;
        }
        let stream = self.stream_mut(sid)?;
        let (name, replace) = (stream.name.clone(), stream.replace);
        // Another write may have used the name since the stream began, or
        // deleted the file this one replaces (then there is nothing to remove).
        let replace = replace.filter(|rid| self.index.by_id.contains_key(rid));
        let name = self.check_stream_name(&name, replace.as_ref())?;

        let build = |c: &Container, stream: &PendingStream| {
            let mut entries = c.index.entries.clone();
            let mut tags = c.index.tags.clone();
            let mut freed: Vec<u32> = Vec::new();
            if let Some(rid) = &stream.replace
                && let Some(&pos) = c.index.by_id.get(rid)
            {
                let old = entries.remove(pos);
                tags.prune(|id| *id != old.id);
                freed.extend(old.pages.iter().map(|p| p.index));
                freed.extend(old.thumb_pages.iter().map(|p| p.index));
            }
            entries.push(IndexEntry {
                id: stream.id,
                kind: EntryKind::File,
                name: name.clone(),
                size: stream.sealed,
                pages: stream.pages.clone(),
                thumb_size: 0,
                thumb_pages: Vec::new(),
            });
            (entries, tags, freed)
        };

        let stream = self
            .streams
            .open
            .get(&sid.0)
            .ok_or(ContainerError::NotFound)?;
        let (entries, tags, freed) = build(self, stream);
        let preview_gen = self.next_generation()?;
        let blob = encode_index(&self.params, preview_gen, &entries, &tags)?;
        if blob.len() > MAX_INDEX_BYTES {
            return Err(ContainerError::InvalidInput(
                "the container directory is too large",
            ));
        }
        let n_index = pages_for_bytes(index_room(self.params.page_size) as u32, blob.len() as u64)?;
        // May grow (one commit of its own; this stream stays open and its
        // pages are saved as free by it).
        self.ensure_capacity(lock, n_index, n_index, freed.len() as u32)?;

        // From here the stream's pages belong to this commit.
        let stream = self
            .streams
            .open
            .remove(&sid.0)
            .ok_or(ContainerError::NotFound)?;
        let (entries, tags, freed) = build(self, &stream);
        let id = stream.id;
        match self.commit_stream(lock, entries, tags, freed) {
            Ok(()) => Ok(id),
            Err(e) => {
                self.release_pages(&stream.pages);
                Err(e)
            }
        }
    }

    fn commit_stream(
        &mut self,
        lock: &VaultLock,
        entries: Vec<IndexEntry>,
        tags: crate::tags::Tags,
        freed: Vec<u32>,
    ) -> Result<(), ContainerError> {
        let new_gen = self.next_generation()?;
        let blob = encode_index(&self.params, new_gen, &entries, &tags)?;
        let n_index = pages_for_bytes(index_room(self.params.page_size) as u32, blob.len() as u64)?;
        let mut work_free = self.free.clone();
        let index_page_nums = alloc_pages(
            &mut work_free,
            self.params.page_count,
            n_index,
            &self.pinned,
        )?;
        let new_index_pages = self.write_index_pages(&index_page_nums, &blob)?;
        let mut retired: Vec<u32> = self.index_pages.iter().map(|p| p.index).collect();
        retired.extend(freed);
        for page in &retired {
            bit_set(&mut work_free, *page, true);
        }
        #[cfg(test)]
        let crash = std::mem::take(&mut self.stream_crash_at_commit)
            .then_some(super::CrashAt::BeforeSuperblock);
        #[cfg(not(test))]
        let crash = None;
        self.commit(
            lock,
            LogicalIndex::new(INDEX_VERSION, entries, tags),
            new_index_pages,
            work_free,
            retired,
            crash,
        )
    }
}
