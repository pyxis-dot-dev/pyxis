//! The repair data of the open vault (`vault.pxr`, see pyxis-core repair.rs):
//! turning it on and off, and keeping it up to date.
//!
//! An update may be long, and must not keep anybody from using the vault. So it
//! goes in small steps, between which others can write. After a write, it starts
//! again when the vault has been left alone for a moment. Most apps are not
//! locked before they are closed, so there is no waiting for Lock: what is not
//! done then is done after the next unlock.

use crate::{AppError, AppService, Session, guard, rw_read, rw_write};
use pyxis_core::problem::Problem;
use pyxis_core::repair::{self, Look, REPAIR_FILE, Repaired, Update};
use pyxis_core::store;
use pyxis_core::vault::Header;
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The vault has to be left alone from one look to the next.
const LOOK_EVERY: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 5 });

/// What was saved last: changes with every write.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Saved {
    /// How often the container was opened in this session.
    opened: u64,
    generation: u64,
    page_count: u32,
}

#[derive(Default)]
pub(crate) struct Protection {
    opened: AtomicU64,
    /// The last update, if it was finished, and how it went.
    last: Mutex<Option<(Saved, Result<Repaired, AppError>)>>,
}

impl Protection {
    pub(crate) fn container_opened(&self) {
        self.opened.fetch_add(1, Ordering::SeqCst);
    }
}

/// For "Vault Info & Maintenance".
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionView {
    pub on: bool,
    pub bytes: u64,
    /// If not, it will be in a moment.
    pub up_to_date: bool,
    /// Pages that were damaged at the last update and could not be repaired.
    pub lost_pages: u64,
    /// Why the last update did not work.
    pub problem: Option<String>,
}

impl Session {
    /// `None` if there can't be any repair data for this vault.
    pub(crate) fn protection_view(&self) -> Option<ProtectionView> {
        if !self.can_be_protected() {
            return None;
        }
        let on = repair::is_protected(&self.dir);
        let bytes = self.dir.join(REPAIR_FILE).metadata();
        let last = guard(&self.protection.last);
        let last = last.as_ref().filter(|_| on);
        let result = last.map(|(_, result)| result);
        Some(ProtectionView {
            on,
            bytes: bytes.map_or(0, |meta| meta.len()),
            up_to_date: last
                .is_some_and(|(saved, result)| Some(*saved) == self.last_saved() && result.is_ok()),
            lost_pages: result.map_or(0, |result| result.as_ref().map_or(0, |r| r.lost)),
            problem: result.and_then(|result| result.as_ref().err().map(|e| e.message.clone())),
        })
    }

    fn can_be_protected(&self) -> bool {
        self.remote.is_none() && !self.is_read_only() && !self.is_synced()
    }

    fn last_saved(&self) -> Option<Saved> {
        self.with_container(|c| self.saved(c))
    }

    fn saved(&self, c: &pyxis_core::container::Container) -> Saved {
        Saved {
            opened: self.protection.opened.load(Ordering::SeqCst),
            generation: c.generation(),
            page_count: c.page_count(),
        }
    }

    /// `None` if something was saved meanwhile, or the vault was locked, or
    /// `goes_on` said no: then the next one does the rest.
    fn update_repair_data(
        &self,
        looks_at_all: bool,
        goes_on: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<Option<Repaired>, AppError> {
        let not_open = || AppError::from("The vault's container is not open.");
        let (saved, damaged, mut update) = self.with_held_lock(|lock| {
            let container = rw_read(&self.container);
            let c = container.as_ref().ok_or_else(not_open)?;
            c.check_file().map_err(|e| self.read_error(e))?;
            let header = Header::from_bytes(&self.header_bytes()).map_err(AppError::of)?;
            store::check_header(&self.dir, &header).map_err(AppError::of)?;
            let damaged = c.repaired_pages();
            let look = match looks_at_all {
                true => Look::Everything,
                false => Look::Changes(&damaged),
            };
            let update = Update::start(&self.dir, lock, &header, look).map_err(AppError::of)?;
            Ok((self.saved(c), damaged, update))
        })?;
        loop {
            // Nobody can write during a step.
            let container = rw_read(&self.container);
            let is_closed = self.closed.load(Ordering::SeqCst);
            let Some(c) = (container.as_ref()).filter(|c| self.saved(c) == saved && !is_closed)
            else {
                return Ok(None);
            };
            if let Some((done, all)) = update.step().map_err(AppError::of)? {
                drop(container);
                if !goes_on(done, all) {
                    return Ok(None);
                }
                continue;
            }
            let result = update.finish().map_err(AppError::of)?;
            c.pages_were_repaired(&damaged);
            let last = guard(&self.protection.last).replace((saved, Ok(result)));
            drop(container);
            // What can't be repaired is not worth saying after every change.
            let known = last
                .and_then(|(_, last)| last.ok())
                .map_or(0, |last| last.lost);
            if (result.pages > 0 || result.lost > known)
                && let Some(events) = guard(&self.events).clone()
            {
                events.vault_repaired(result.pages, result.lost);
            }
            return Ok(Some(result));
        }
    }

    /// Whether anything was saved since the last update, or was found damaged.
    fn needs_update(&self) -> bool {
        let last = guard(&self.protection.last);
        let Some((_, result)) = last
            .as_ref()
            .filter(|last| Some(last.0) == self.last_saved())
        else {
            return true;
        };
        let is_damaged = self.with_container(|c| !c.repaired_pages().is_empty());
        result.is_ok() && is_damaged == Some(true)
    }
}

/// Keeps the repair data of this vault up to date until it is locked, if it has
/// any.
pub(crate) fn keep_up_to_date(session: &Arc<Session>) {
    if !session.can_be_protected() {
        return;
    }
    let session = Arc::downgrade(session);
    let look = move || {
        let mut seen = None;
        loop {
            std::thread::sleep(LOOK_EVERY.max(Duration::from_millis(20)));
            let Some(session) = session.upgrade() else {
                return;
            };
            if session.closed.load(Ordering::SeqCst) {
                return;
            }
            let saved = session.last_saved();
            let is_left_alone = saved.is_some() && seen == Some(saved);
            seen = Some(saved);
            if !is_left_alone || !repair::is_protected(&session.dir) || !session.needs_update() {
                continue;
            }
            let result = session.update_repair_data(false, &mut |_, _| true);
            if let (Err(e), Some(saved)) = (result, saved) {
                // It is shown, and tried again after the next change.
                *guard(&session.protection.last) = Some((saved, Err(e)));
            }
        }
    };
    let thread = std::thread::Builder::new().name("pyxis-protect".into());
    // Without the thread, the repair data gets old, which `up_to_date` says.
    drop(thread.spawn(look));
}

impl AppService {
    /// Makes repair data for the open vault. If it has some, all of the vault is
    /// checked against it, and what is damaged is repaired.
    pub fn protect_vault(&self) -> Result<Repaired, AppError> {
        self.ensure_not_rekeying()?;
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let result = self.with_session(|session| {
            session.require_protectable()?;
            let stop = || cancel.load(Ordering::SeqCst) || session.closed.load(Ordering::SeqCst);
            let emit = |what: &str, done: u64, total: u64| {
                if !session.closed.load(Ordering::SeqCst) {
                    let label = format!("{what}… {}%", done * 100 / total.max(1));
                    self.emit_progress_items(label, done, total.max(1));
                }
            };
            let is_new = !repair::is_protected(&session.dir);
            if is_new {
                // What is damaged already would be protected as it is.
                let mut progress =
                    |done: u32, total: u32| emit("Checking", done.into(), total.into());
                let report = session.container_check(&mut progress, &stop)?;
                if !report.is_fully_ok() {
                    return Err(AppError::with(
                        Problem::Damaged,
                        "This vault is already damaged, so there is nothing good to protect. Check it to see what is damaged, and recover the rest into a new vault.",
                    ));
                }
            }
            let result = loop {
                let mut goes_on = |done, all| {
                    emit("Protecting", done, all);
                    !stop()
                };
                match session.update_repair_data(true, &mut goes_on) {
                    // Something was saved meanwhile, such as a preview.
                    Ok(None) if !stop() => {}
                    Ok(Some(result)) => break Ok(result),
                    Ok(None) => break Err(AppError::kind(Problem::Cancelled)),
                    Err(e) => break Err(e),
                }
            };
            if is_new && result.is_err() {
                session.remove_repair_data()?;
            }
            result
        });
        // The last "n %" must not stay up as a progress bar.
        self.emit_progress(String::new(), 0, 0);
        result
    }

    /// Deletes the repair data of the open vault.
    pub fn unprotect_vault(&self) -> Result<(), AppError> {
        self.ensure_not_rekeying()?;
        let _operation = self.begin_operation()?;
        self.with_session(|session| {
            session.require_protectable()?;
            session.remove_repair_data()
        })
    }
}

impl Session {
    fn require_protectable(&self) -> Result<(), AppError> {
        self.require_mutable()?;
        match self.can_be_protected() {
            true => Ok(()),
            false => Err(AppError::from("This vault can't have repair data.")),
        }
    }

    fn remove_repair_data(&self) -> Result<(), AppError> {
        self.with_held_lock(|lock| {
            // Not during a step.
            let _container = rw_write(&self.container);
            repair::remove(&self.dir, lock).map_err(AppError::of)?;
            *guard(&self.protection.last) = None;
            Ok(())
        })
    }
}

/// Whether `dir` is a vault, also if its `vault.pxh` is lost but can be
/// restored. Not the copy that a move has not finished.
pub(crate) fn is_vault(dir: &std::path::Path) -> bool {
    dir.join(store::HEADER_FILE).is_file()
        || (!crate::relocate::is_unfinished(dir) && repair::has_header(dir))
}

#[cfg(test)]
mod tests;
