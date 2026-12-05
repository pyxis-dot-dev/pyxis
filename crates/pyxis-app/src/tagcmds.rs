//! Tag commands for the page: add/remove a tag on the selection, rename or
//! delete a tag everywhere. Listing tags is part of `list_entries`.
//!
//! The tags themselves live encrypted in the container index
//! (docs/FORMAT.md). The page only ever sends what it already
//! shows: entry ids, vault folder names and the tag text the user typed.
//! Every tag is checked and normalized in pyxis-core (length, invisible and
//! direction-changing characters, upper/lower case), so a page bug can't
//! store anything the CLI would refuse.

use crate::files::{ItemRef, sources};
use crate::panel::ensure_not_rekeying;
use crate::{AppError, blocking, with_checked_session};
use pyxis_core::ops;
use pyxis_core::tags;
use serde::Serialize;
use tauri::AppHandle;

/// What a tag change did, for the page's message line.
#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TagChange {
    /// Files that changed (files that already had / didn't have the tag
    /// are not counted).
    changed: usize,
    /// How many files the selection stood for (a folder = its files).
    files: usize,
    /// The tag as stored (normalized: "  Beach  " -> "Beach").
    tag: String,
}

/// Normalized form for the reply, or the text as typed if it's invalid
/// (then the core call refuses it anyway, with the reason).
fn shown(tag: &str) -> String {
    tags::normalize_tag(tag).unwrap_or_else(|_| tag.trim().to_owned())
}

/// Adds (`add = true`) or removes `tag` on the selected files and folders.
async fn change_on_selection(
    app: AppHandle,
    items: Vec<ItemRef>,
    tag: String,
    add: bool,
) -> Result<TagChange, AppError> {
    ensure_not_rekeying(&app)?;
    let srcs = sources(&items)?;
    blocking(move || {
        with_checked_session(&app, |session| {
            // Ids from the CURRENT catalog: a stale page can't tag an id
            // that no longer exists (it is simply not found).
            let ids = container_file_ids(session, &srcs)?;
            let changed = session.change_tags(|t| {
                if add {
                    t.add(&ids, &tag)
                } else {
                    t.remove(&ids, &tag)
                }
            })?;
            Ok(TagChange {
                changed,
                files: ids.len(),
                tag: shown(&tag),
            })
        })
    })
    .await
}

/// "Add tag…" on the selection (one or many files and folders).
#[tauri::command]
pub(crate) async fn tags_add(
    app: AppHandle,
    items: Vec<ItemRef>,
    tag: String,
) -> Result<TagChange, AppError> {
    change_on_selection(app, items, tag, true).await
}

/// Removes a tag (clicking × on a chip, or "Remove tag" on a selection).
#[tauri::command]
pub(crate) async fn tags_remove(
    app: AppHandle,
    items: Vec<ItemRef>,
    tag: String,
) -> Result<TagChange, AppError> {
    change_on_selection(app, items, tag, false).await
}

/// Renames a tag on every file (onto an existing tag = merge them).
#[tauri::command]
pub(crate) async fn tags_rename(
    app: AppHandle,
    from: String,
    to: String,
) -> Result<TagChange, AppError> {
    ensure_not_rekeying(&app)?;
    blocking(move || {
        with_checked_session(&app, |session| {
            let changed = session.change_tags(|t| t.rename(&from, &to))?;
            Ok(TagChange {
                changed,
                files: changed,
                tag: shown(&to),
            })
        })
    })
    .await
}

/// Deletes a tag from every file. The files themselves are not touched.
#[tauri::command]
pub(crate) async fn tags_delete(app: AppHandle, tag: String) -> Result<TagChange, AppError> {
    ensure_not_rekeying(&app)?;
    blocking(move || {
        with_checked_session(&app, |session| {
            let changed = session.change_tags(|t| t.delete(&tag))?;
            Ok(TagChange {
                changed,
                files: changed,
                tag: shown(&tag),
            })
        })
    })
    .await
}

/// File ids a selection stands for inside a container (a folder = every
/// file under it, at any depth; folder records themselves are not tagged).
fn container_file_ids(
    session: &crate::Session,
    sources: &[ops::Source],
) -> Result<Vec<pyxis_core::vault::EntryId>, AppError> {
    use pyxis_core::container::EntryKind;
    let listed = session.container_list()?;
    let mut ids = Vec::new();
    for source in sources {
        match source {
            ops::Source::Entry(id) => {
                let entry = listed
                    .iter()
                    .find(|e| e.id == *id)
                    .ok_or_else(|| AppError::from("That file is no longer in the vault."))?;
                if entry.kind == EntryKind::File {
                    ids.push(*id);
                } else {
                    let prefix = format!("{}/", entry.name);
                    ids.extend(
                        listed
                            .iter()
                            .filter(|e| e.kind == EntryKind::File && e.name.starts_with(&prefix))
                            .map(|e| e.id),
                    );
                }
            }
            ops::Source::Folder(path) => {
                let prefix = format!("{path}/");
                ids.extend(
                    listed
                        .iter()
                        .filter(|e| e.kind == EntryKind::File && e.name.starts_with(&prefix))
                        .map(|e| e.id),
                );
            }
        }
    }
    ids.sort();
    ids.dedup();
    Ok(ids)
}
