//! Tag operations: add/remove a tag on the selection, rename or delete a
//! tag everywhere. Listing tags is part of `list_entries`.

use crate::files::{ItemRef, sources};
use crate::{AppError, AppService, Session};
use pyxis_core::ops;
use pyxis_core::tags;
use serde::Serialize;

/// What a tag change did, for the UI's message line.
#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TagChange {
    /// Files that changed (files that already had / didn't have the tag
    /// are not counted).
    pub changed: usize,
    /// How many files the selection stood for (a folder = its files).
    pub files: usize,
    /// The tag as stored (normalized: "  Beach  " -> "Beach").
    pub tag: String,
}

/// Normalized form for the reply, or the text as typed if it's invalid
/// (then the core call refuses it anyway, with the reason).
fn shown(tag: &str) -> String {
    tags::normalize_tag(tag).unwrap_or_else(|_| tag.trim().to_owned())
}

impl AppService {
    fn change_tag_on_selection(
        &self,
        items: Vec<ItemRef>,
        tag: String,
        add: bool,
    ) -> Result<TagChange, AppError> {
        self.ensure_not_rekeying()?;
        let srcs = sources(&items)?;
        self.with_checked_session(|session| {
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
    }

    /// "Add tag…" on the selection (one or many files and folders).
    pub fn tags_add(&self, items: Vec<ItemRef>, tag: String) -> Result<TagChange, AppError> {
        self.change_tag_on_selection(items, tag, true)
    }

    /// Removes a tag (clicking × on a chip, or "Remove tag" on a selection).
    pub fn tags_remove(&self, items: Vec<ItemRef>, tag: String) -> Result<TagChange, AppError> {
        self.change_tag_on_selection(items, tag, false)
    }

    /// Renames a tag on every file (onto an existing tag = merge them).
    pub fn tags_rename(&self, from: String, to: String) -> Result<TagChange, AppError> {
        self.ensure_not_rekeying()?;
        self.with_checked_session(|session| {
            let changed = session.change_tags(|t| t.rename(&from, &to))?;
            Ok(TagChange {
                changed,
                files: changed,
                tag: shown(&to),
            })
        })
    }

    /// Deletes a tag from every file. The files themselves are not touched.
    pub fn tags_delete(&self, tag: String) -> Result<TagChange, AppError> {
        self.ensure_not_rekeying()?;
        self.with_checked_session(|session| {
            let changed = session.change_tags(|t| t.delete(&tag))?;
            Ok(TagChange {
                changed,
                files: changed,
                tag: shown(&tag),
            })
        })
    }
}

/// File ids a selection stands for inside a container (a folder = every
/// file under it, at any depth; folder records themselves are not tagged).
fn container_file_ids(
    session: &Session,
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
