//! Packs of a new vault that somebody stores somewhere else than in its
//! folder, such as on a server.
//!
//! Only for a vault that is being made. The packs go there one by one as they
//! get full, so there need not be room for all of them here. The folder then
//! has only `vault.pxh` and the root, as for a
//! [`PackSource`](super::PackSource).

use super::Packs;
use crate::container::{Container, ContainerError, Disk};
use std::fs;
use std::io::ErrorKind;
use std::sync::Arc;

/// Takes the packs of a new vault. All that it gets is encrypted.
pub trait PackTarget: Send + Sync {
    /// Stores the pack with this id (see [`pack_name`](super::pack_name)). May
    /// return before that is done. If it does not work, one of the next calls
    /// says so.
    fn write(&self, id: [u8; 16], bytes: Vec<u8>) -> Result<(), ContainerError>;

    /// Returns when all of them are stored.
    fn finish(&self) -> Result<(), ContainerError>;
}

impl Container {
    /// From now on, new packs go to `target`.
    pub(in crate::container) fn write_packs_to(
        &mut self,
        target: Arc<dyn PackTarget>,
    ) -> Result<(), ContainerError> {
        self.disk.packs_mut()?.target = Some(target);
        Ok(())
    }

    /// Moves the packs to the target, if there is one, that the saved state
    /// still has in the folder, and waits until all are stored.
    pub(in crate::container) fn finish_target(
        &mut self,
        should_stop: &dyn Fn() -> bool,
    ) -> Result<(), ContainerError> {
        let Disk::Packs(packs) = &self.disk else {
            return Ok(());
        };
        let Some(target) = &packs.target else {
            return Ok(());
        };
        for pack in &self.index.packs.list {
            if should_stop() {
                return Err(ContainerError::Cancelled);
            }
            let path = packs.pack_path(&pack.id);
            match fs::read(&path) {
                Ok(bytes) => target.write(pack.id, bytes)?,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            }
            packs.delete_pack(&pack.id);
        }
        target.finish()
    }
}

impl Packs {
    /// Whether the packs that are written now stay in the vault folder.
    pub(super) fn is_for_folder(&self) -> bool {
        self.target.is_none() && self.place.is_none()
    }
}
