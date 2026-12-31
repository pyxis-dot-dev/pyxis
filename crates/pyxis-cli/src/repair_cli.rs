//! `pyxis protect`, and keeping `vault.pxr` up to date after other commands.

use crate::{
    CliResult, Command, Passwords, RecoveryAction, TagAction, TrashAction, Unlocked, progress_bar,
};
use pyxis_core::container::{self, Container, format_byte_size};
use pyxis_core::repair::{self, Look, REPAIR_FILE, Repaired};
use pyxis_core::store::{self, VaultLock};
use pyxis_core::vault::{Header, Layout};
use std::error::Error;
use std::path::{Path, PathBuf};

pub(crate) fn protect(pw: &mut Passwords, dir: &Path, off: bool) -> CliResult {
    let Unlocked {
        key,
        _lock: lock,
        header,
    } = crate::unlock_vault(pw, dir)?;
    if off {
        repair::remove(dir, &lock)?;
        println!("The repair data is deleted. Damage can't be repaired any more.");
        return Ok(());
    }
    if let Layout::Packs { .. } = header.container().layout {
        return Err(
            "a vault for a synced folder can't have repair data yet (nothing was done)".into(),
        );
    }
    if !repair::is_protected(dir) {
        // What is damaged already would be protected as it is.
        let bar = progress_bar(1, "Checking");
        let mut progress = |done, total: u32| {
            bar.set_length(u64::from(total.max(1)));
            bar.set_position(u64::from(done));
        };
        let report = container::check(dir, key, &lock, &mut progress, &|| false)?;
        bar.finish_and_clear();
        if !report.is_fully_ok() {
            return Err("this vault is already damaged, so there is nothing good to protect. Run `pyxis check` to see what is damaged, and `pyxis recover` to copy the rest into a new vault (nothing was changed)".into());
        }
    }
    let result = update(dir, &lock, &header, Look::Everything)?;
    if result.pages > 0 {
        println!("Repaired {} damaged page(s).", result.pages);
    }
    if result.lost > 0 {
        return Err(format!(
            "{} damaged page(s) can't be repaired. Run `pyxis check` to see if they belong to a file",
            result.lost
        )
        .into());
    }
    let size = dir.join(REPAIR_FILE).metadata()?.len();
    println!(
        "The vault is protected: up to 48 damaged pages in a row can be repaired. {REPAIR_FILE} has {}.",
        format_byte_size(size)
    );
    Ok(())
}

fn update(
    dir: &Path,
    lock: &VaultLock,
    header: &Header,
    look: Look<'_>,
) -> Result<Repaired, Box<dyn Error>> {
    let bar = progress_bar(1, "Protecting");
    let result = repair::update(dir, lock, header, look, &mut |done, total| {
        bar.set_length(total);
        bar.set_position(done);
        true
    });
    bar.finish_and_clear();
    Ok(result?)
}

/// After a command that may have changed this vault.
pub(crate) fn refresh(dir: &Path) -> CliResult {
    if !repair::is_protected(dir) {
        return Ok(());
    }
    // The command has just checked or written this header.
    let (lock, header) = store::open_exclusive(dir)?;
    let result = update(dir, &lock, &header, Look::Changes(&[]))
        .map_err(|e| crate::context("the command is done, but not the repair data", e))?;
    if result.pages > 0 {
        eprintln!("Repaired {} damaged page(s).", result.pages);
    }
    if result.lost > 0 {
        eprintln!(
            "Warning: {} damaged page(s) can't be repaired. Run `pyxis check` to see if they belong to a file.",
            result.lost
        );
    }
    Ok(())
}

/// After reading from a vault.
pub(crate) fn tell_repaired(c: &Container) {
    let pages = c.repaired_pages().len();
    if pages > 0 {
        eprintln!(
            "Warning: {pages} page(s) of the vault are damaged. They could be worked out from the repair data. Run `pyxis protect` to repair them on the disk, and check if the disk is failing."
        );
    }
}

/// The vault that a command may change.
pub(crate) fn changed_vault(command: &Command) -> Option<PathBuf> {
    match command {
        Command::Add { dir, .. }
        | Command::Passwd { dir, .. }
        | Command::Rekey { dir }
        | Command::Mv { dir, .. }
        | Command::Cp { dir, .. }
        | Command::Mkdir { dir, .. }
        | Command::Rm { dir, .. }
        | Command::Grow { dir, .. }
        | Command::Compact { dir, .. }
        | Command::Merge {
            dir,
            dry_run: false,
            ..
        }
        | Command::Trash {
            action: TrashAction::Restore { dir, .. } | TrashAction::Empty { dir },
        }
        | Command::Tag {
            action:
                TagAction::Add { dir, .. }
                | TagAction::Remove { dir, .. }
                | TagAction::Rename { dir, .. }
                | TagAction::Delete { dir, .. },
        }
        | Command::Recovery {
            action:
                RecoveryAction::Create { dir }
                | RecoveryAction::Remove { dir }
                | RecoveryAction::Unlock { dir, .. },
        } => Some(dir.clone()),
        _ => None,
    }
}
