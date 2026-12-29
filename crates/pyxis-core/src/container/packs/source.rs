//! Packs that are not in the vault folder, but are read a page at a time from
//! somewhere else, such as a server.
//!
//! The vault folder then has only `vault.pxh` and the roots. Such a vault can
//! be read and not changed: a [`PackSource`] has nothing to write with. For
//! that, there is [`PackPlace`](super::PackPlace).

use super::{PageRef, file_name};
use crate::container::ContainerError;
use std::sync::Arc;

/// A page of a pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PackPage {
    /// The id of the pack, which is its file name (see [`pack_name`]).
    pub pack: [u8; 16],
    /// Its number in the pack: it starts at this many times the page size.
    pub index: u32,
}

/// Why a page could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceError {
    /// The pack is not there, or does not have this page yet.
    NotHere,
    /// Nobody knows: the place cannot be reached, or did not answer.
    Unreachable,
}

/// The pages that are probably read after the one that is read now, in order.
#[derive(Clone, Copy)]
pub struct Ahead<'a> {
    pages: &'a [PageRef],
    needed: usize,
}

impl<'a> Ahead<'a> {
    pub const NOTHING: Ahead<'static> = Ahead {
        pages: &[],
        needed: 0,
    };

    /// What comes after `pages[at]`, of which everything before `pages[end]`
    /// will be read for sure.
    pub(crate) fn of(pages: &'a [PageRef], at: usize, end: usize) -> Ahead<'a> {
        let pages = pages.get(at + 1..).unwrap_or_default();
        let needed = end.saturating_sub(at + 1).min(pages.len());
        Ahead { pages, needed }
    }

    pub fn pages(&self) -> impl Iterator<Item = PackPage> + 'a {
        self.pages.iter().map(PackPage::from)
    }

    /// How many of them will be read for sure.
    pub fn needed(&self) -> usize {
        self.needed
    }
}

impl From<&PageRef> for PackPage {
    fn from(page: &PageRef) -> PackPage {
        PackPage {
            pack: page.instance,
            index: page.index,
        }
    }
}

/// Where the packs of a vault are read from. All that it gets to see and
/// gives is encrypted, and is checked before it is used.
pub trait PackSource: Send + Sync {
    /// The packs there are and their lengths in bytes, as far as is known
    /// without asking.
    fn packs(&self) -> Vec<([u8; 16], u64)>;

    /// The page. May take long.
    fn read(&self, page: PackPage, ahead: Ahead<'_>) -> Result<Vec<u8>, SourceError>;

    /// What was read of this page is not right. Whether reading it again may
    /// give something else.
    fn forget(&self, page: PackPage) -> bool;
}

/// The file name of a pack.
pub fn pack_name(id: &[u8; 16]) -> String {
    file_name(id, super::PACK_ENDING)
}

/// The id of the pack that has this file name.
pub fn pack_id(name: &str) -> Option<[u8; 16]> {
    super::id_of(name, super::PACK_ENDING)
}

/// Whether a root can have this file name.
pub fn is_root_name(name: &str) -> bool {
    super::id_of(name, super::ROOT_ENDING).is_some()
}

impl super::Packs {
    /// The packs are read from there, and nothing can be changed.
    pub(in crate::container) fn read_from(&mut self, source: Arc<dyn PackSource>) {
        self.source = Some(source);
    }

    /// Marks local packs read-only so zero writes or deletes are allowed.
    pub(in crate::container) fn set_read_only(&mut self) {
        self.read_only = true;
    }

    /// [`ContainerError::ViewOnly`] unless all files are local and writable.
    pub(in crate::container) fn check_local(&self) -> Result<(), ContainerError> {
        if self.read_only || self.source.is_some() {
            Err(ContainerError::ViewOnly)
        } else {
            Ok(())
        }
    }
}
