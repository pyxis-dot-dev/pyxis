//! A vault that is changed where it is, although that is not a folder of this
//! device: its packs are read from a [`PackPlace`], and new files go there.
//!
//! The vault folder has only a copy of `vault.pxh` and the roots, as for any
//! [`PackSource`]. A save works as always (`packs/save.rs`): the packs first,
//! then the root. Only that here it waits until the place has all the packs,
//! and says so, before it lets go of the root. Without its root, a save that
//! was cut short is nothing but files that no state of the vault lists.

use super::{PackId, Packs, RootId, file_name};
use crate::container::{Container, ContainerError, Disk};
use crate::store;
use crate::vault::{Header, Layout, VaultKey};
use std::path::Path;
use std::sync::Arc;

/// Where the files of an open vault are read and written. All that it gets to
/// see is encrypted.
pub trait PackPlace: super::PackSource {
    /// Starts to store a new pack. May return before that is done. If it does
    /// not work, one of the next calls says so.
    fn write_pack(&self, id: [u8; 16], bytes: Vec<u8>) -> Result<(), ContainerError>;

    /// Returns when all these packs are stored to their last byte and can be
    /// read. An error if one of them is not.
    fn wait_for(&self, packs: &[[u8; 16]]) -> Result<(), ContainerError>;

    /// Stores a root (see [`root_name`]), and returns when it is there.
    fn write_root(&self, id: [u8; 16], bytes: &[u8]) -> Result<(), ContainerError>;

    /// Deletes a root that could not be stored. True only if it is certain
    /// that it is not there, and will not appear later.
    fn delete_root(&self, id: [u8; 16]) -> bool;

    /// No state of the vault lists this pack, or will. It may be on its way.
    /// Does not wait until it is gone, and it is no error if it stays.
    fn delete_pack(&self, id: [u8; 16]);

    /// What `vault.pxh` is there now.
    fn read_header(&self) -> Result<Vec<u8>, ContainerError>;
}

/// The file name of a root.
pub fn root_name(id: &[u8; 16]) -> String {
    file_name(id, super::ROOT_ENDING)
}

impl Container {
    /// Opens a pack vault that is in `place`, and can be changed there. `dir`
    /// has a copy of its `vault.pxh` and its roots.
    ///
    /// What would read or rewrite all of the vault, clean it up or change
    /// `vault.pxh` is refused as for [`open_from`](Self::open_from).
    pub fn open_in(
        dir: &Path,
        key: VaultKey,
        lock: &store::VaultLock,
        place: Arc<dyn PackPlace>,
    ) -> Result<Container, ContainerError> {
        let mut container = Container::open_from(dir, key, lock, place.clone())?;
        let packs = container.disk.packs_mut()?;
        packs.place = Some(place);
        packs.read_only = false; // `open_from` allows nothing else.
        container.read_only = false;
        Ok(container)
    }

    /// Before a root is stored in another place: `vault.pxh` there must still
    /// be for our key, or nobody could read what is saved.
    pub(super) fn check_place(&self) -> Result<(), ContainerError> {
        let Disk::Packs(packs) = &self.disk else {
            return Ok(());
        };
        let Some(place) = &packs.place else {
            return Ok(());
        };
        let header = Header::from_bytes(&place.read_header()?);
        self.check_header(header.map_err(|_| ContainerError::ChangedOnDisk)?)
    }

    pub(super) fn check_header(&self, header: Header) -> Result<(), ContainerError> {
        let is_ours = *header.container() == self.params && header.verify_mac(&self.key).is_ok();
        (is_ours && self.params.layout != Layout::SingleFile)
            .then_some(())
            .ok_or(ContainerError::ChangedOnDisk)
    }
}

impl Packs {
    /// [`ContainerError::ViewOnly`] unless new files can be written, here or
    /// in the place where the vault is.
    pub(in crate::container) fn check_writable(&self) -> Result<(), ContainerError> {
        if self.read_only || (self.source.is_some() && self.place.is_none()) {
            Err(ContainerError::ViewOnly)
        } else {
            Ok(())
        }
    }

    /// Returns when everything that was written for the change that is being
    /// made is stored.
    pub(super) fn wait_for_draft(&self) -> Result<(), ContainerError> {
        let Some(place) = &self.place else {
            return Ok(());
        };
        let ids: Vec<PackId> = self.draft.written.iter().map(|(id, _)| *id).collect();
        place.wait_for(&ids)
    }

    /// Stores a root in the place where the vault is, if that is not here.
    pub(super) fn send_root(&self, id: &RootId, bytes: &[u8]) -> Result<(), ContainerError> {
        match &self.place {
            Some(place) => place.write_root(*id, bytes),
            None => Ok(()),
        }
    }
}
