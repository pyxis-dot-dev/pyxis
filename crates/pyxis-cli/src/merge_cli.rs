//! `pyxis merge`: takes the changes of another copy into a vault.

use super::container_cli::{open_opened, warn_if_degraded, write_err};
use super::{CliResult, Passwords, context, progress_bar, unlock_vault};
use indicatif::ProgressBar;
use pyxis_core::container::{
    Container, MergeChoices, MergeReport, MergeVersion, OtherCopy, format_byte_size,
};
use pyxis_core::store::{self, VaultLock};
use pyxis_core::vault::{self, Layout};
use std::cell::RefCell;
use std::error::Error;
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

pub(crate) fn merge(
    pw: &mut Passwords,
    dir: &Path,
    from: Option<&Path>,
    dry_run: bool,
    auto_grow: bool,
    other_keyfile: Option<&Path>,
) -> CliResult {
    let Some(from) = from else {
        return merge_states(pw, dir, dry_run);
    };
    let real = |path: &Path| {
        fs::canonicalize(path).map_err(|e| context(format!("couldn't open {}", path.display()), e))
    };
    let (own, other_path) = (real(dir)?, real(from)?);
    if other_path == own || other_path == own.join(store::CONTAINER_FILE) {
        return Err("that is the vault itself, not another copy of it".into());
    }
    let unlocked = unlock_vault(pw, dir)?;
    let (mut c, lock) = open_opened(dir, unlocked)?;
    warn_if_degraded(&c);
    let other = open_other(pw, &c, from, other_keyfile)?;
    c.set_auto_grow(auto_grow);
    let report = merge_one(&mut c, &lock, &other, dry_run)?;
    if dry_run || report.is_nothing_new() {
        return Ok(());
    }
    println!("Merged. {} was not changed.", from.display());
    let is_conflict_copy = other_path.parent() == Some(&*own);
    if is_conflict_copy && report.complete && report.tags_left_out == 0 {
        println!("Everything in it is in the vault now, so you can delete it.");
    }
    Ok(())
}

/// Takes in what other devices saved in the same folder at the same time.
fn merge_states(pw: &mut Passwords, dir: &Path, dry_run: bool) -> CliResult {
    let header = store::read_header(dir)?;
    if header.container().layout == Layout::SingleFile {
        return Err(
            "say what to merge: the conflict copy of vault.pxc, or the folder of another vault"
                .into(),
        );
    }
    let unlocked = unlock_vault(pw, dir)?;
    let (mut c, lock) = open_opened(dir, unlocked)?;
    let count = c.other_states().len();
    if count == 0 {
        println!("There is nothing to merge.");
        return Ok(());
    }
    if dry_run {
        for (nth, state) in c.other_states().iter().enumerate() {
            println!("State {} of {count}:", nth + 1);
            let other = OtherCopy::open_state(&c, &state.file)?;
            merge_one(&mut c, &lock, &other, true)?;
        }
        return Ok(());
    }
    // Each merge takes the state out of the list, and perhaps others with it.
    // One may need a pack that was deleted because of another one, and does
    // not when that one is merged. So the others are tried first.
    let mut at = 0;
    while let Some(state) = c.other_states().get(at) {
        let merged = OtherCopy::open_state(&c, &state.file)
            .map_err(Into::into)
            .and_then(|other| merge_one(&mut c, &lock, &other, false));
        match merged {
            Ok(_) if c.other_states().contains(state) => {
                return Err("a state of this vault could not be merged completely".into());
            }
            Ok(_) => at = 0,
            Err(_) if at + 1 < c.other_states().len() => at += 1,
            Err(e) => return Err(e),
        }
    }
    println!("Merged.");
    Ok(())
}

/// Says what merging `other` does, and does it unless this is a `dry_run`.
fn merge_one(
    c: &mut Container,
    lock: &VaultLock,
    other: &OtherCopy,
    dry_run: bool,
) -> Result<MergeReport, Box<dyn Error>> {
    let plan = c.plan_merge(other, &|| false)?;
    print_report(plan.report(), if dry_run { "would be" } else { "will be" });
    if dry_run {
        println!("Nothing was changed (--dry-run).");
        return Ok(plan.report().clone());
    }
    let bar: RefCell<Option<ProgressBar>> = RefCell::default();
    let result = c.merge(
        lock,
        other,
        &plan,
        &MergeChoices::default(),
        &mut |done, total| {
            bar.borrow_mut()
                .get_or_insert_with(|| progress_bar(total, "Merging"))
                .set_position(done);
        },
        &|| false,
    );
    if let Some(bar) = bar.into_inner() {
        bar.finish_and_clear();
    }
    result.map_err(write_err)?;
    Ok(plan.report().clone())
}

fn open_other(
    pw: &mut Passwords,
    vault: &Container,
    from: &Path,
    keyfile: Option<&Path>,
) -> Result<OtherCopy, Box<dyn Error>> {
    if !from.is_dir() {
        return Ok(OtherCopy::open_file(vault, from)?);
    }
    if let Some(other) = OtherCopy::open_folder(vault, from)? {
        return Ok(other);
    }
    let header = store::read_header(from)?;
    let digest = keyfile
        .map(|path| {
            pyxis_core::recovery::keyfile_digest_path(path)
                .map_err(|e| context(format!("couldn't read keyfile {}", path.display()), e))
        })
        .transpose()?;
    let digest = digest.or_else(|| pw.keyfile_digest().map(|d| Zeroizing::new(*d)));
    let digest = digest.filter(|_| header.requires_keyfile());
    let password = pw.read("Password of the other vault: ")?;
    let key = vault::unlock_with_keyfile(&header, password.as_bytes(), digest.as_deref())
        .map_err(|e| context("couldn't unlock the other vault", e))?;
    Ok(OtherCopy::open_vault(from, key)?)
}

fn print_names(what: &str, names: &[String]) {
    if !names.is_empty() {
        println!("{what} ({}):", names.len());
        for name in names {
            println!("  {name}");
        }
    }
}

/// `be`: whether it "will be" or "would be" done.
fn print_report(report: &MergeReport, be: &str) {
    if !report.same_vault {
        println!("This is another vault, so its files {be} added and nothing is deleted.");
    }
    print_names("New", &report.added);
    print_names("Changed in the other copy", &report.updated);
    print_names("Deleted in the other copy", &report.deleted);
    let renamed: Vec<_> = (report.renamed.iter())
        .map(|(old, new)| format!("{old} -> {new}"))
        .collect();
    print_names("Renamed", &renamed);
    if report.retagged > 0 {
        println!("With changed tags: {}", report.retagged);
    }
    if !report.conflicts.is_empty() {
        println!(
            "Changed in both copies ({}). Both versions {be} kept:",
            report.conflicts.len()
        );
        for conflict in &report.conflicts {
            let line = |version: &MergeVersion, other: &MergeVersion, from: &str| {
                let newer = version.saved_at > other.saved_at && other.saved_at.is_some();
                println!(
                    "  {}  ({}, from {from}{})",
                    version.name,
                    format_byte_size(version.size),
                    if newer { ", saved later" } else { "" }
                );
            };
            line(&conflict.ours, &conflict.theirs, "this vault");
            line(&conflict.theirs, &conflict.ours, "the other copy");
        }
    }
    if !report.unsure.is_empty() {
        println!(
            "Missing in one copy ({}). An older Pyxis saved it, so it is not known whether \
they were deleted there. They {be} kept:",
            report.unsure.len()
        );
        for file in &report.unsure {
            let from = if file.is_ours {
                "this vault"
            } else {
                "the other copy"
            };
            println!("  {}  (only in {from})", file.name);
        }
    }
    if report.skipped > 0 {
        println!("Already in this vault: {}", report.skipped);
    }
    if report.is_nothing_new() {
        println!("The other copy has nothing new.");
    }
    if report.tags_left_out > 0 {
        eprintln!(
            "Warning: {} tag(s) do not fit into the vault and are left out.",
            report.tags_left_out
        );
    }
    if !report.complete {
        eprintln!(
            "Warning: the other copy could not be read in full. Its last change may be missing, \
perhaps because it is not completely synced yet. Keep it and merge it again later."
        );
    }
}
