//! Copies the open vault into a new one in a folder of another app.
//!
//! The packs go straight there ([`upload`](super::upload)), so the phone needs
//! no room for them. What stays here is what [`mirror`](super::mirror) would
//! fetch, so the new vault is on the list of vaults at once.

use super::upload::{NewVault, Patience, left_behind};
use super::{Place, RemoteState, mirror};
use crate::errors::AppError;
use crate::providers::PickedTreeInfo;
use crate::{AppService, Session, guard, platform, relocate};
use pyxis_core::container::{ROOTS_DIR, is_root_name};
use pyxis_core::store::{self, HEADER_FILE};
use pyxis_core::vault::{self, Layout};
use serde::Serialize;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

const LABEL: &str = "Copying to the other folder…";
/// Where in the folder of the mirror the vault is made.
const NEW_DIR: &str = "new";

/// Where a copy of the open vault is to go.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CopyDest {
    /// For [`AppService::convert_vault`].
    pub path: String,
    /// If it is in another app: the name of the folder that was chosen there.
    pub remote_folder: Option<String>,
}

/// A folder in another app that the user chose for a copy.
pub(crate) struct Chosen {
    /// The mirror of the new vault. It is not there yet.
    dir: PathBuf,
    tree: PickedTreeInfo,
    name: String,
}

/// How the new vault is made.
pub(crate) struct NewSynced<'a> {
    pub(crate) password: &'a [u8],
    pub(crate) keyfile_digest: Option<&'a [u8; 32]>,
    pub(crate) hide_used: bool,
    pub(crate) page_size: u32,
}

impl RemoteState {
    /// What was chosen, if it is for the copy that is to go to `dest`.
    pub(crate) fn take_chosen(&self, dest: &Path) -> Option<Chosen> {
        guard(&self.chosen).take_if(|chosen| chosen.dir == dest)
    }
}

/// Whether the folder is in another app, and not in the phone's own storage.
/// Those of the phone itself that have no path are refused later.
pub(super) fn is_in_another_app(tree: &PickedTreeInfo) -> bool {
    !tree.uri.starts_with("content://com.android.")
}

impl AppService {
    /// Android: where a copy of the open vault goes that is called `name`.
    /// `place` is as for [`recover_dest_from_name`](Self::recover_dest_from_name).
    /// A copy for a synced folder can also go to a folder of another app.
    /// `None` when the folder picker was cancelled.
    pub fn copy_dest_from_name(
        &self,
        name: &str,
        place: Option<String>,
        to_synced: bool,
    ) -> Result<Option<CopyDest>, AppError> {
        let on_phone = |path| CopyDest {
            path,
            remote_folder: None,
        };
        if !to_synced || place.as_deref() != Some("pick") || self.device.pyxis_os {
            let path = self.recover_dest_from_name(name, place)?;
            return Ok(path.map(on_phone));
        }
        let name = platform::validate_vault_name(name)?;
        let ticket = self.picker.begin();
        let picked = self.providers.picker.pick_new_vault_tree();
        drop(ticket);
        let Some(tree) = picked? else {
            return Ok(None);
        };
        if !is_in_another_app(&tree) {
            let primary = self.providers.picker.ensure_all_files()?;
            let root = relocate::tree_path(&tree.uri, &tree.root_id, &primary)?;
            let path = self.new_vault_path(&root, false, name)?;
            return Ok(Some(on_phone(path)));
        }
        let dir = (self.remote_root()?).join(store::to_hex(&vault::new_entry_id()));
        let dest = CopyDest {
            path: dir.display().to_string(),
            remote_folder: Some(tree.name.clone()),
        };
        *guard(&self.remote.chosen) = Some(Chosen {
            dir,
            tree,
            name: name.to_owned(),
        });
        Ok(Some(dest))
    }

    /// Copies everything in the open vault into a new one for a synced folder,
    /// in the folder that was chosen. If that does not work, nothing is left
    /// there.
    pub(crate) fn copy_to_app(
        &self,
        chosen: &Chosen,
        session: &Arc<Session>,
        new: &NewSynced<'_>,
    ) -> Result<(), AppError> {
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let _files = guard(&self.remote.files);
        self.emit_progress(LABEL.into(), 0, 0);
        let should_stop = {
            let session = session.clone();
            move || cancel.load(Ordering::SeqCst) || session.closed.load(Ordering::SeqCst)
        };
        let reach = self.reach();
        let made = NewVault::make(reach, &chosen.tree, &chosen.name, &should_stop);
        let result = made.and_then(|folder| {
            let place = folder.place();
            let copied = (place.save(&chosen.dir).map_err(AppError::of))
                .and_then(|()| self.copy_into(&folder, chosen, session, new, should_stop));
            copied.map_err(|e| {
                if !session.closed.load(Ordering::SeqCst) {
                    self.emit_progress("Deleting the unfinished copy…".into(), 0, 0);
                }
                // It was never kept, and is only a copy.
                let _ = mirror::delete(&chosen.dir);
                if folder.remove() {
                    e
                } else {
                    left_behind(e, &chosen.name)
                }
            })
        });
        // The last update must not stay up as a progress bar.
        self.emit_progress(String::new(), 0, 0);
        result?;
        // The copy is done. If it can't be put on the list, the user can still
        // choose it in the other app.
        if self.list_copy(chosen).is_err() {
            let _ = mirror::delete(&chosen.dir);
        }
        Ok(())
    }

    fn copy_into(
        &self,
        folder: &NewVault,
        chosen: &Chosen,
        session: &Arc<Session>,
        new: &NewSynced<'_>,
        should_stop: impl Fn() -> bool + Clone + Send + Sync + 'static,
    ) -> Result<(), AppError> {
        let (hide_used, page_size) = (new.hide_used, new.page_size);
        let total = session.with_container_res(|c| c.converted_len(hide_used, page_size))?;
        let progress = {
            let (events, session) = (self.providers.events.clone(), session.clone());
            move |done: u64| {
                if !session.closed.load(Ordering::SeqCst) {
                    events.progress(crate::Progress {
                        label: LABEL.into(),
                        done: done.min(total),
                        total,
                        cancellable: true,
                        unit: crate::ProgressUnit::Bytes,
                    });
                }
            }
        };
        let uploads = folder.uploads(self.patience(), should_stop.clone(), progress)?;
        let made = chosen.dir.join(NEW_DIR);
        let copied = session.with_container_mut_res(|c| {
            c.convert_to(
                &made,
                uploads.clone(),
                new.password,
                new.keyfile_digest,
                Layout::Packs { hide_used },
                Some(page_size),
                &mut |_, _| {},
                &should_stop,
            )
        });
        let result = (copied.map_err(|e| uploads.error().unwrap_or(e))).and_then(|_| {
            let header = fs::read(made.join(HEADER_FILE)).map_err(AppError::of)?;
            let roots = roots_in(&made.join(ROOTS_DIR)).map_err(AppError::of)?;
            folder.complete(&uploads, roots, (HEADER_FILE, header))
        });
        uploads.stop(&|| false);
        result
    }

    pub(super) fn patience(&self) -> Patience {
        #[cfg(test)]
        if let Some(patience) = *guard(&self.remote.patience) {
            return patience;
        }
        Patience::default()
    }

    /// Puts the new vault on the list of vaults.
    fn list_copy(&self, chosen: &Chosen) -> io::Result<()> {
        let made = chosen.dir.join(NEW_DIR);
        for name in [ROOTS_DIR, HEADER_FILE] {
            fs::rename(made.join(name), chosen.dir.join(name))?;
        }
        fs::remove_dir_all(made)?;
        if !guard(&self.settings).remember_known(&chosen.dir) {
            return Err(io::Error::other("it is not to be remembered"));
        }
        self.save_settings_now();
        // Without that, the vault can be read until Pyxis is closed. After
        // that, opening it says that the user has to choose it again.
        let _ = self.providers.picker.keep_tree(&chosen.tree.uri);
        Ok(())
    }

    /// Gives back the permission to read the folders at this address, unless
    /// another vault is in one of them.
    pub(super) fn release_unused_tree(&self, root: &Path, uri: &str) {
        let is_used = |(_, place): &(PathBuf, Place)| place.uri == uri;
        if !mirror::all_in(root).iter().any(is_used) {
            // It may not have been kept, or the user took it back.
            let _ = self.providers.picker.release_tree(uri);
        }
    }
}

fn roots_in(dir: &Path) -> io::Result<Vec<(String, Vec<u8>)>> {
    let mut roots = Vec::new();
    for item in fs::read_dir(dir)? {
        let item = item?;
        if let Ok(name) = item.file_name().into_string()
            && is_root_name(&name)
        {
            roots.push((name, fs::read(item.path())?));
        }
    }
    Ok(roots)
}
