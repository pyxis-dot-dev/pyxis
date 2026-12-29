//! Vaults for a folder that a sync app copies between devices.
//!
//! They have packs and roots instead of `vault.pxc` (pyxis-core
//! `container/packs.rs`), so several devices can save without overwriting
//! each other. This module makes such vaults, copies a vault from one layout
//! to the other, says what is not here yet, and cleans up. What two devices
//! saved at the same time is merged when the vault is unlocked. What needs
//! more work, or arrives later, is offered like any other copy (`merge.rs`).

use crate::errors::AppError;
use crate::providers::EventSink;
use crate::remote::NewSynced;
use crate::{AppService, Feature, Progress, ProgressUnit, Session, guard};
use pyxis_core::container::{
    self, Container, MAX_PACK_PAGE_SIZE, Opening, PACK_PAGE_SIZE, SyncState,
};
use pyxis_core::problem::Problem;
use pyxis_core::store::{self, VaultLock};
use pyxis_core::vault::{self, EntryId, Header, Layout};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// How long old files are deleted while somebody waits for the vault to open.
/// The next time goes on with it.
const CLEANING: Duration = Duration::from_secs(3);
/// Opening that is done sooner shows nothing.
const SAY_AFTER: Duration = Duration::from_secs(1);

/// Whether the vault has the pack layout, for synced folders.
pub(crate) fn is_synced(header: &Header) -> bool {
    matches!(header.container().layout, vault::Layout::Packs { .. })
}

/// The page size of a new vault for a synced folder.
fn page_size(large: bool) -> u32 {
    if large {
        MAX_PACK_PAGE_SIZE
    } else {
        PACK_PAGE_SIZE
    }
}

/// Figures about an open vault for a synced folder.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncedDetails {
    /// It is padded, so its size does not say how much is in it.
    pub hide_used: bool,
    /// It can have 4 TiB instead of 1.
    pub large: bool,
    /// The size of all files in the folder, which others can see.
    pub total_bytes: u64,
    pub used_bytes: u64,
}

/// What a sync app still has to bring to the open vault, and what other
/// devices saved at the same time.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatus {
    /// Saved changes that can't be read yet.
    pub unread: u64,
    /// States of the vault that are still to be merged.
    pub others: u64,
    /// The ids of the files whose data is not here.
    pub missing: Vec<String>,
    /// The names of files of which both versions were kept when the vault was
    /// unlocked, because two devices had changed them.
    pub both_kept: Vec<String>,
}

/// What cleaning up a vault for a synced folder would do.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CleanupDetails {
    pub current_bytes: u64,
    /// About how large the folder is then.
    pub proposed_bytes: u64,
    /// About how much has to be uploaded for it.
    pub written_bytes: u64,
    /// Saved changes that could not be read for a month. They stay, unless
    /// the user wants them deleted.
    pub unread: u64,
}

impl From<&SyncState> for SyncStatus {
    fn from(sync: &SyncState) -> SyncStatus {
        SyncStatus {
            unread: sync.unread as u64,
            others: sync.others as u64,
            missing: sync.missing.iter().map(|id| store::to_hex(id)).collect(),
            both_kept: Vec::new(),
        }
    }
}

/// Merges what other devices saved at the same time, and deletes what nobody
/// has needed for a month. Returns the files of which both versions were kept.
/// Why a state could not be merged is not said here: it stays one of the
/// copies to merge, and trying that says it.
pub(crate) fn catch_up(
    container: &mut Container,
    lock: &VaultLock,
    should_stop: &dyn Fn() -> bool,
) -> Result<Vec<(EntryId, EntryId)>, AppError> {
    let merged = container.merge_other_states(lock, should_stop);
    if should_stop() {
        return Err(AppError::kind(Problem::Cancelled));
    }
    let start = Instant::now();
    let goes_on = || start.elapsed() < CLEANING && !should_stop();
    container
        .delete_expired_while(lock, &goes_on)
        .map_err(AppError::of)?;
    Ok(merged.both_kept)
}

/// Runs `f`, which opens a vault that may be on a server. If that takes long,
/// it says so, and how far it is.
pub(crate) fn with_opening<T>(
    events: &dyn EventSink,
    should_stop: &(dyn Fn() -> bool + Sync),
    f: impl FnOnce(&Opening<'_>) -> T,
) -> T {
    let start = Instant::now();
    let shown = Mutex::new((0, 0));
    let show = || {
        let (done, total) = *guard(&shown);
        events.progress(Progress {
            label: "Opening the vault…".into(),
            done,
            total,
            cancellable: true,
            unit: ProgressUnit::Items,
        });
    };
    let progress = |done: u64, total: u64| {
        {
            let mut shown = guard(&shown);
            shown.0 = done.max(shown.0);
            shown.1 = total;
        }
        // The events are for people: not one for every file.
        if done.is_multiple_of(16) && start.elapsed() >= SAY_AFTER {
            show();
        }
    };
    std::thread::scope(|scope| {
        let (ended, end) = mpsc::channel::<()>();
        // Also if nothing is counted yet: there has to be a Cancel button.
        let timer = std::thread::Builder::new().name("pyxis-opening".into());
        let _ = timer.spawn_scoped(scope, || {
            let end = end;
            if end.recv_timeout(SAY_AFTER) == Err(RecvTimeoutError::Timeout) {
                show();
            }
        });
        let result = f(&Opening {
            progress: &progress,
            should_stop,
        });
        drop(ended);
        result
    })
}

impl Session {
    /// Whether the open vault has the layout for a synced folder.
    pub fn is_synced(&self) -> bool {
        self.with_container(|c| c.params().layout != Layout::SingleFile)
            .unwrap_or(false)
    }

    /// `None` for a vault with a single file.
    pub fn synced_details(&self) -> Result<Option<SyncedDetails>, AppError> {
        let of_vault = self.with_container(|c| match c.params().layout {
            Layout::Packs { hide_used } => Some((
                hide_used,
                c.page_size() == MAX_PACK_PAGE_SIZE,
                c.used_bytes(),
            )),
            Layout::SingleFile => None,
        });
        let Some((hide_used, large, used_bytes)) = of_vault.flatten() else {
            return Ok(None);
        };
        let total_bytes = match &self.remote {
            Some(remote) => remote.total_bytes(),
            None => {
                let files = container::pack_files(&self.dir).map_err(AppError::of)?;
                files.iter().map(|f| f.bytes).sum()
            }
        };
        Ok(Some(SyncedDetails {
            hide_used,
            large,
            total_bytes,
            used_bytes,
        }))
    }

    /// `None` for a vault with a single file.
    pub fn sync_status(&self) -> Result<Option<SyncStatus>, AppError> {
        if self.remote.is_none() {
            self.with_container_mut_res(Container::look_for_states)?;
        }
        self.with_container_res(|c| {
            let Some(sync) = c.sync_state()? else {
                return Ok(None);
            };
            let name = |id: &EntryId| c.meta(id).ok().map(|(name, _)| name);
            let both_kept = guard(&self.both_kept);
            let pairs = (both_kept.iter()).filter_map(|(a, b)| Some([name(a)?, name(b)?]));
            Ok(Some(SyncStatus {
                both_kept: pairs.flatten().collect(),
                ..SyncStatus::from(&sync)
            }))
        })
    }
}

impl AppService {
    /// Turns the picked empty folder into a new vault for a folder that is
    /// synced, and unlocks it. With `hide_used` its size does not say how
    /// much is in it. With `large` it can have 4 TiB instead of 1, and every
    /// save writes at least 4 MiB instead of 1.
    pub fn create_synced_vault(
        &self,
        password: Zeroizing<String>,
        algorithm: Option<String>,
        strength: Option<String>,
        hide_used: bool,
        large: bool,
    ) -> Result<(), AppError> {
        self.check_synced_allowed()?;
        self.create_vault_with(password, algorithm, strength, |new, should_stop| {
            Container::create_packs(
                new.dir,
                new.password,
                new.keyfile_digest,
                new.algorithm,
                new.kdf,
                page_size(large),
                hide_used,
                should_stop,
            )
        })
    }

    /// Copies everything in the open vault into a new one at `dest` with this
    /// layout. The open vault is not changed. The new one opens with the same
    /// `password` and keyfile, but has a new master key and no recovery key.
    /// That is also how a vault for a synced folder gets a new master key, or
    /// becomes a `large` one (see [`create_synced_vault`](Self::create_synced_vault)).
    ///
    /// `dest` can be what [`copy_dest_from_name`](Self::copy_dest_from_name)
    /// gave for a folder of another app.
    ///
    /// Nothing is made if anything in the vault can't be read, is still being
    /// synced, or was saved by another device and not merged yet.
    pub fn convert_vault(
        &self,
        dest: String,
        password: Zeroizing<String>,
        layout: Layout,
        large: bool,
    ) -> Result<(), AppError> {
        self.check_feature(Feature::SaveVaults)?;
        self.ensure_not_rekeying()?;
        let session = self.current_session().ok_or_else(AppError::locked)?;
        session.require_local()?;
        if layout != Layout::SingleFile {
            self.check_synced_allowed()?;
        } else if !session.is_synced() {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This vault has a single file already. For a new master key, use Rekey.",
            ));
        }
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let dest = PathBuf::from(dest);
        let in_another_app = self.remote.take_chosen(&dest);
        if in_another_app.is_none() {
            self.check_vault_location(&dest)?;
        }
        let digest = session.current_keyfile_digest();
        // A password with a typing error would lock the user out of the copy.
        let header = store::read_header(&session.dir).map_err(AppError::of)?;
        vault::unlock_with_keyfile(&header, password.as_bytes(), digest.as_deref())
            .map_err(AppError::of)?;
        if let Some(chosen) = in_another_app {
            let Layout::Packs { hide_used } = layout else {
                return Err(AppError::kind(Problem::NotOnThisDevice));
            };
            let new = NewSynced {
                password: password.as_bytes(),
                keyfile_digest: digest.as_deref(),
                hide_used,
                page_size: page_size(large),
            };
            return self.copy_to_app(&chosen, &session, &new);
        }
        let mut progress = |done: u32, total: u32| {
            if !session.closed.load(Ordering::SeqCst) {
                let (done, total) = (u64::from(done), u64::from(total.max(1)));
                self.emit_progress_items(format!("Copying… {done}/{total}"), done, total);
            }
        };
        let stop = || cancel.load(Ordering::SeqCst) || session.closed.load(Ordering::SeqCst);
        let result = session.with_container_mut_res(|c| {
            let digest = digest.as_deref();
            c.convert(
                &dest,
                password.as_bytes(),
                digest,
                layout,
                (layout != Layout::SingleFile).then(|| page_size(large)),
                &mut progress,
                &stop,
            )
        });
        // The last update must not stay up as a progress bar.
        self.emit_progress(String::new(), 0, 0);
        result?;
        self.remember_recovered_vault(&dest);
        Ok(())
    }

    /// What a sync app still has to bring to the open vault. `None` if it is
    /// not one for a synced folder.
    pub fn sync_status(&self) -> Result<Option<SyncStatus>, AppError> {
        self.ensure_not_rekeying()?;
        self.with_session(|session| session.sync_status())
    }

    /// What [`clean_up`](Self::clean_up) would do. `None` if there is nothing
    /// to gain, or if the vault is not one for a synced folder.
    pub fn cleanup_details(&self) -> Result<Option<CleanupDetails>, AppError> {
        self.ensure_not_rekeying()?;
        self.with_session(|session| {
            session.require_local()?;
            let plan = session.with_container_mut_res(|c| {
                c.look_for_states()?;
                c.cleanup_plan()
            })?;
            Ok(plan.map(|plan| CleanupDetails {
                current_bytes: plan.current_bytes,
                proposed_bytes: plan.proposed_bytes,
                written_bytes: plan.written_bytes,
                unread: plan.unread as u64,
            }))
        })
    }

    /// Makes the open vault as small as it can be, and deletes everything it
    /// does not need. All devices should have synced before. Saved changes that
    /// could not be read for a month are only deleted with `drop_unread`.
    pub fn clean_up(&self, drop_unread: bool) -> Result<(), AppError> {
        self.ensure_not_rekeying()?;
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let result = self.with_checked_session(|session| {
            let mut progress = |done: u64, total: u64| {
                if !session.closed.load(Ordering::SeqCst) {
                    self.emit_progress("Cleaning up…".into(), done, total);
                }
            };
            let stop = || cancel.load(Ordering::SeqCst) || session.closed.load(Ordering::SeqCst);
            session.container_clean_up(drop_unread, &mut progress, &stop)
        });
        // The last update must not stay up as a progress bar.
        self.emit_progress(String::new(), 0, 0);
        result
    }

    /// pyxisOS doesn't have the layout for synced folders yet: `pyxis-sysd`
    /// only makes a folder with `vault.pxc` writable (`LAW-03.4`).
    fn check_synced_allowed(&self) -> Result<(), AppError> {
        if !self.device.pyxis_os {
            return Ok(());
        }
        let mut e = AppError::with(
            Problem::NotOnThisDevice,
            "This vault is made for a synced folder. pyxisOS can't open such vaults yet.",
        );
        e.hint = "Open it on a computer or phone. There you can also copy it into a vault with a \
                  single file, which pyxisOS can open."
            .into();
        Err(e)
    }

    /// Refuses a vault that this device can't have open.
    pub(crate) fn check_layout(&self, header: &Header) -> Result<(), AppError> {
        if is_synced(header) {
            self.check_synced_allowed()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
