//! The trash for the UI. What it is, and what is kept for how long, is in
//! `pyxis_core::container::trash`.

use crate::errors::AppError;
use crate::files::{ItemRef, UndoItem, forget_cached, selected_ids, sources};
use crate::{AddResult, AppService, Session, parse_id};
use pyxis_core::container::{Container, ContainerError, EntryKind, TrashedEntry};
use pyxis_core::ops::Source;
use pyxis_core::store::{VaultLock, to_hex};
use pyxis_core::vault::EntryId;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

/// A file or folder in the trash. Names are secret (Vault Law 5).
pub struct TrashItem {
    pub id: String,
    /// Where it was.
    pub name: String,
    pub is_folder: bool,
    pub size: u64,
    /// In ms since 1970. What was deleted together has the same time.
    pub deleted_at: u64,
}

#[derive(Default)]
pub struct TrashResult {
    /// How many files are in the trash now.
    pub files: usize,
    pub errors: Vec<String>,
    /// For "Undo": the old names.
    pub undo: Vec<UndoItem>,
}

impl AppService {
    /// Moves files and folders to the trash, in one commit.
    pub fn fm_trash(&self, items: Vec<ItemRef>) -> Result<TrashResult, AppError> {
        self.ensure_not_rekeying()?;
        let srcs = sources(&items)?;
        self.with_checked_session(|session| session.trash(&srcs, now()?))
    }

    /// What is in the trash, the latest first.
    pub fn trash_list(&self) -> Result<Vec<TrashItem>, AppError> {
        self.ensure_not_rekeying()?;
        let trashed = self.with_session(Session::trashed)?;
        Ok(trashed
            .into_iter()
            .map(|e| TrashItem {
                id: to_hex(&e.id),
                name: e.name,
                is_folder: e.kind == EntryKind::Folder,
                size: e.size,
                deleted_at: e.deleted_at,
            })
            .collect())
    }

    /// Puts files and folders back where they were. Says how many files that
    /// were.
    pub fn trash_restore(&self, ids: Vec<String>) -> Result<usize, AppError> {
        self.ensure_not_rekeying()?;
        let ids = parse_ids(&ids)?;
        self.with_checked_session(|session| {
            let files = session.change_trash(|c, lock| c.restore(lock, &ids))?;
            Ok(files.len())
        })
    }

    /// Deletes files and folders in the trash for good.
    pub fn trash_delete(&self, ids: Vec<String>) -> Result<(), AppError> {
        self.ensure_not_rekeying()?;
        let ids = parse_ids(&ids)?;
        self.with_checked_session(|session| session.delete_trashed(&ids))
    }

    /// For an import that waits for the vault to grow: empties the trash
    /// first. Asks again if that is not enough.
    pub fn empty_trash_and_import(&self, token: String) -> Result<AddResult, AppError> {
        self.ensure_not_rekeying()?;
        let waiting = {
            let _operation = self.begin_operation()?;
            let waiting = self.take_growing_import(&token)?;
            self.with_checked_session(|session| {
                let all: Vec<_> = session.trashed()?.iter().map(|e| e.id).collect();
                session.delete_trashed(&all)
            })?;
            waiting
        };
        self.start_import(waiting.plan, waiting.wipe, waiting.delete)
    }
}

impl Session {
    fn trashed(&self) -> Result<Vec<TrashedEntry>, AppError> {
        self.with_container(Container::trashed)
            .ok_or_else(|| AppError::from("The vault's container is not open."))
    }

    fn change_trash<T>(
        &self,
        f: impl FnOnce(&mut Container, &VaultLock) -> Result<T, ContainerError>,
    ) -> Result<T, AppError> {
        self.require_mutable()?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        self.with_held_lock(|lock| self.with_container_mut_res(|c| f(c, lock)))
    }

    fn trash(&self, srcs: &[Source], now: u64) -> Result<TrashResult, AppError> {
        self.require_mutable()?;
        let listed = self.container_list()?;
        let mut result = TrashResult::default();
        let ids = selected_ids(&listed, srcs, &mut result.errors);
        let out = self.change_trash(|c, lock| c.trash(lock, &ids, now))?;
        forget_cached(self, &out.removed);
        let files: HashSet<EntryId> = (listed.iter())
            .filter(|e| e.kind == EntryKind::File)
            .map(|e| e.id)
            .collect();
        result.files = out
            .moved
            .iter()
            .filter(|(id, _)| files.contains(id))
            .count();
        result.errors.extend((out.too_long.iter()).map(|name| {
            format!("{name}: this path is too long for the trash. It can only be deleted for good.")
        }));
        result.undo = (out.moved.into_iter())
            .map(|(id, name)| UndoItem {
                id: to_hex(&id),
                name,
            })
            .collect();
        Ok(result)
    }

    fn delete_trashed(&self, ids: &[EntryId]) -> Result<(), AppError> {
        self.change_trash(|c, lock| c.delete_trashed(lock, ids))?;
        forget_cached(self, ids);
        Ok(())
    }

    /// Makes room for new files. Writes nothing if nothing is old enough.
    pub(crate) fn delete_old_trash(&self) -> Result<(), AppError> {
        let now = now()?;
        let gone = self.change_trash(|c, lock| c.delete_old_trash(lock, now))?;
        forget_cached(self, &gone);
        Ok(())
    }
}

fn parse_ids(ids: &[String]) -> Result<Vec<EntryId>, AppError> {
    ids.iter().map(|id| parse_id(id)).collect()
}

/// In ms since 1970. With no idea of the time, nothing can say how long a file
/// has been in the trash.
fn now() -> Result<u64, AppError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| u64::try_from(time.as_millis()).ok())
        .ok_or_else(|| AppError::from("The date of this device is wrong. Set it, then try again."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyxis_core::vault::Algorithm;

    const NOW: u64 = 1_767_225_600_000;

    fn session(files: &[&str]) -> (tempfile::TempDir, Session, Vec<EntryId>) {
        let dir = tempfile::tempdir().unwrap();
        let (_h, key, lock, c) =
            Container::create_for_tests(dir.path(), b"testpass1", Algorithm::DEFAULT, 1024, 64)
                .unwrap();
        let session = Session::new(dir.path().to_path_buf(), key, lock, c);
        let ids = (files.iter())
            .map(|name| {
                let mut data = std::io::Cursor::new(name.as_bytes());
                session
                    .container_add_from_reader(name, name.len() as u64, &mut data)
                    .unwrap()
            })
            .collect();
        (dir, session, ids)
    }

    #[test]
    fn a_deleted_file_is_seen_only_in_the_trash() {
        let (_dir, session, ids) = session(&["Album/a.txt", "Album/b.txt", "c.txt"]);
        session
            .change_tags(|tags| tags.add(&[ids[0]], "family"))
            .unwrap();
        crate::guard(&session.thumbs)
            .insert(ids[0], crate::media::Thumb::new(vec![1], "image/jpeg"));

        let srcs = [Source::Folder("Album".into()), Source::Entry([9; 16])];
        let out = session.trash(&srcs, NOW).unwrap();
        assert_eq!((out.files, out.errors.len(), out.undo.len()), (2, 1, 2));
        let list = session.entry_list().unwrap();
        let names: Vec<_> = list.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["c.txt"]);
        assert!(list.tags.is_empty() && list.folders.is_empty());
        assert_eq!(session.container_list().unwrap().len(), 1);
        // The normal delete does not reach into the trash.
        let gone = crate::files::delete_items(&session, &[Source::Entry(ids[0])]).unwrap();
        assert_eq!((gone.deleted, gone.errors.len()), (0, 1));
        assert_eq!(session.trashed().unwrap().len(), 2);

        // "Undo" gives every file its old name.
        let undo = out.undo.iter();
        let wanted: Vec<_> = undo
            .map(|u| (parse_id(&u.id).unwrap(), u.name.clone()))
            .collect();
        crate::files::container_undo(&session, &wanted).unwrap();
        assert_eq!(session.container_list().unwrap().len(), 3);

        session.trash(&[Source::Entry(ids[0])], NOW).unwrap();
        session.delete_trashed(&ids[..1]).unwrap();
        assert!(session.trashed().unwrap().is_empty());
        assert!(crate::guard(&session.thumbs).get(&ids[0]).is_none());
        assert!(session.delete_trashed(&ids[1..2]).is_err(), "not in it");
    }

    #[test]
    fn an_import_cannot_put_files_in_the_trash() {
        let name = ".pyxis-trash/1-0a1b2c3d/a.txt";
        assert_eq!(crate::import::join_prefix("", name), None);
        assert_eq!(crate::import::join_prefix(".pyxis-trash", "a.txt"), None);
        assert!(crate::import::check_prefix(".pyxis-trash/1-0a1b2c3d").is_err());
        assert!(crate::import::join_prefix("Backup", name).is_some());
        assert!(crate::archive::guard::sanitize_member_path(name, 32).is_err());
    }
}
