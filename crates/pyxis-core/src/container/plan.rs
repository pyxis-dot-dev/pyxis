//! Planning helpers for container rename / move / copy.
//!
//! Entry names may contain `/`. A path prefix that some names already
//! use, or an explicit folder record, is treated as a folder, the same
//! way `list` and `rm -r` already do.

use super::{ContainerError, EntryKind, ListedEntry, is_reserved};
use crate::ops;
use crate::vault::{EntryId, clean_entry_path};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// What a user-typed name refers to inside a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerSource {
    Entry(EntryId),
    /// An implicit folder: every name equal to this prefix (if a folder
    /// entry existed) or starting with `prefix/`.
    Prefix(String),
}

/// One planned file rename or copy: the entry `id` currently named `from`
/// should become (or be copied as) `to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub id: EntryId,
    pub from: String,
    pub to: String,
}

/// Looks up an exact file name, or an implicit folder prefix.
pub fn find_source(entries: &[ListedEntry], name: &str) -> Option<ContainerSource> {
    let name = name.strip_suffix('/').unwrap_or(name);
    if let Some(e) = entries.iter().find(|e| e.name == name) {
        // An explicit folder record is the folder: include its children.
        if e.kind == EntryKind::Folder {
            return Some(ContainerSource::Prefix(name.to_owned()));
        }
        return Some(ContainerSource::Entry(e.id));
    }
    if implicit_members(entries, name).next().is_some() {
        Some(ContainerSource::Prefix(name.to_owned()))
    } else {
        None
    }
}

/// True when `name` is an implicit folder (some entry lives under it).
/// A regular file whose name equals `name` is not a folder.
pub fn is_implicit_folder(entries: &[ListedEntry], name: &str) -> bool {
    let name = name.strip_suffix('/').unwrap_or(name);
    if name.is_empty() {
        return true; // the vault root
    }
    implicit_members(entries, name).next().is_some()
}

fn implicit_members<'a>(
    entries: &'a [ListedEntry],
    prefix: &'a str,
) -> impl Iterator<Item = &'a ListedEntry> {
    let child = format!("{prefix}/");
    entries.iter().filter(move |e| {
        e.name.starts_with(&child) || (e.name == prefix && e.kind == EntryKind::Folder)
    })
}

fn clean_name(name: &str) -> Result<String, ContainerError> {
    if is_reserved(name) {
        return Err(ContainerError::InvalidInput(
            "the name .pyxis-trash is reserved",
        ));
    }
    clean_entry_path(name).ok_or(ContainerError::InvalidInput("that name is not a safe path"))
}

fn clean_folder(name: &str) -> Result<String, ContainerError> {
    if name.is_empty() {
        return Ok(String::new());
    }
    clean_name(name)
}

/// Plans renaming one file or implicit folder to `new_leaf` in the same
/// parent folder (`new_leaf` must be a single path component).
pub fn plan_rename(
    entries: &[ListedEntry],
    source: &ContainerSource,
    new_leaf: &str,
) -> Result<Vec<Planned>, ContainerError> {
    if new_leaf.contains('/') {
        return Err(ContainerError::InvalidInput(
            "the new name must be a single part, without '/'",
        ));
    }
    let leaf = clean_name(new_leaf)?;
    if leaf.contains('/') {
        return Err(ContainerError::InvalidInput(
            "the new name must be a single part, without '/'",
        ));
    }
    let folder = match source {
        ContainerSource::Entry(id) => {
            let e = entries
                .iter()
                .find(|e| e.id == *id)
                .ok_or(ContainerError::NotFound)?;
            ops::parent(&e.name).to_owned()
        }
        ContainerSource::Prefix(prefix) => ops::parent(prefix).to_owned(),
    };
    plan_relocate(entries, source, &ops::join(&folder, &leaf), false)
}

/// Plans giving a file or implicit folder the full new name `to`.
pub fn plan_relocate(
    entries: &[ListedEntry],
    source: &ContainerSource,
    to: &str,
    copy: bool,
) -> Result<Vec<Planned>, ContainerError> {
    let to = clean_name(to)?;
    let mut planned = Vec::new();
    match source {
        ContainerSource::Entry(id) => {
            let e = entries
                .iter()
                .find(|e| e.id == *id)
                .ok_or(ContainerError::NotFound)?;
            if copy || to != e.name {
                planned.push(Planned {
                    id: *id,
                    from: e.name.clone(),
                    to,
                });
            }
        }
        ContainerSource::Prefix(prefix) => {
            let _ = clean_name(prefix)?;
            let members: Vec<_> = implicit_members(entries, prefix).collect();
            if members.is_empty() {
                return Err(ContainerError::NotFound);
            }
            if to.starts_with(&format!("{prefix}/")) {
                return Err(ContainerError::InvalidInput(
                    "cannot move a folder into itself",
                ));
            }
            if copy || to != *prefix {
                for e in members {
                    let new_name = format!("{to}{}", &e.name[prefix.len()..]);
                    let new_name = clean_name(&new_name)?;
                    planned.push(Planned {
                        id: e.id,
                        from: e.name.clone(),
                        to: new_name,
                    });
                }
            }
        }
    }
    Ok(planned)
}

/// Plans moving or copying the sources into `folder` (`""` = the top level).
pub fn plan_into(
    entries: &[ListedEntry],
    sources: &[ContainerSource],
    folder: &str,
    copy: bool,
) -> Result<Vec<Planned>, ContainerError> {
    let folder = clean_folder(folder)?;
    let by_id: HashMap<EntryId, &ListedEntry> = entries.iter().map(|e| (e.id, e)).collect();
    let mut planned = Vec::new();
    for source in sources {
        match source {
            ContainerSource::Entry(id) => {
                let e = by_id.get(id).copied().ok_or(ContainerError::NotFound)?;
                let dest = clean_name(&ops::join(&folder, ops::leaf(&e.name)))?;
                if copy || dest != e.name {
                    planned.push(Planned {
                        id: *id,
                        from: e.name.clone(),
                        to: dest,
                    });
                }
            }
            ContainerSource::Prefix(prefix) => {
                let dest = ops::join(&folder, ops::leaf(prefix));
                planned.extend(plan_relocate(entries, source, &dest, copy)?);
            }
        }
    }
    Ok(planned)
}

/// How a planned name collides with something already in the vault
/// (or with another planned name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerConflictKind {
    /// A file already has this exact name.
    Exists,
    /// Two planned items would receive the same name.
    SameTarget,
    /// The name is already used as an implicit folder prefix.
    FolderInTheWay,
    /// A file is in the way of an implicit folder destination.
    FileInTheWay,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerConflict {
    pub from: String,
    pub target: String,
    pub kind: ContainerConflictKind,
    /// The existing entry that occupies `target`, if it is a single file.
    pub existing: Option<EntryId>,
}

/// Conflicts among `planned` names, ignoring names that a non-copy move
/// is itself vacating.
pub fn find_conflicts(
    entries: &[ListedEntry],
    planned: &[Planned],
    copy: bool,
) -> Vec<ContainerConflict> {
    let moving_away: HashSet<&str> = if copy {
        HashSet::new()
    } else {
        planned.iter().map(|p| p.from.as_str()).collect()
    };
    let mut by_name: HashMap<&str, &ListedEntry> = HashMap::with_capacity(entries.len());
    let mut implicit_folders: HashSet<&str> = HashSet::new();
    for e in entries {
        by_name.insert(e.name.as_str(), e);
        if e.kind == EntryKind::Folder {
            implicit_folders.insert(e.name.as_str());
        }
        for (slash, _) in e.name.match_indices('/') {
            implicit_folders.insert(&e.name[..slash]);
        }
    }
    let mut by_target: BTreeMap<&str, Vec<&Planned>> = BTreeMap::new();
    for p in planned {
        by_target.entry(p.to.as_str()).or_default().push(p);
    }
    let mut out = Vec::new();
    for (target, group) in &by_target {
        if group.len() > 1 {
            for p in group {
                out.push(ContainerConflict {
                    from: p.from.clone(),
                    target: (*target).to_owned(),
                    kind: ContainerConflictKind::SameTarget,
                    existing: None,
                });
            }
            continue;
        }
        let p = group[0];
        if moving_away.contains(target) {
            continue;
        }
        if let Some(existing) = by_name.get(*target).copied() {
            out.push(ContainerConflict {
                from: p.from.clone(),
                target: (*target).to_owned(),
                kind: ContainerConflictKind::Exists,
                existing: Some(existing.id),
            });
            continue;
        }
        let norm_target = target.strip_suffix('/').unwrap_or(target);
        if norm_target.is_empty() || implicit_folders.contains(norm_target) {
            out.push(ContainerConflict {
                from: p.from.clone(),
                target: (*target).to_owned(),
                kind: ContainerConflictKind::FolderInTheWay,
                existing: None,
            });
            continue;
        }
    }
    // A file sitting where a folder destination would go (e.g. moving
    // "album/" onto an existing file named "album"): some dest is
    // "album/..." and a file named "album" already exists.
    for p in planned {
        let mut folder = ops::parent(&p.to).to_owned();
        while !folder.is_empty() {
            if !moving_away.contains(folder.as_str())
                && let Some(existing) = by_name.get(folder.as_str()).copied()
            {
                if existing.kind == EntryKind::Folder {
                    folder = ops::parent(&folder).to_owned();
                    continue;
                }
                out.push(ContainerConflict {
                    from: p.from.clone(),
                    target: folder.clone(),
                    kind: ContainerConflictKind::FileInTheWay,
                    existing: Some(existing.id),
                });
            }
            folder = ops::parent(&folder).to_owned();
        }
    }
    out
}

/// A free "photo (2).jpg"-style name under `folder`, avoiding `taken`.
pub fn available_name(taken: &BTreeSet<String>, folder: &str, leaf: &str) -> String {
    for n in 2..10_000u32 {
        let candidate = ops::join(folder, &ops::with_number(leaf, n));
        if !taken.contains(&candidate) {
            return candidate;
        }
    }
    // Extremely unlikely; the caller will then hit NameTaken and refuse.
    ops::join(folder, &ops::with_number(leaf, 10_000))
}

/// Names that should be treated as taken after the planned changes
/// (existing names not being vacated, plus already chosen new names).
pub fn taken_names(entries: &[ListedEntry], planned: &[Planned], copy: bool) -> BTreeSet<String> {
    let vacating: BTreeSet<&str> = if copy {
        BTreeSet::new()
    } else {
        planned.iter().map(|p| p.from.as_str()).collect()
    };
    let mut taken: BTreeSet<String> = entries
        .iter()
        .filter(|e| !vacating.contains(e.name.as_str()))
        .map(|e| e.name.clone())
        .collect();
    for p in planned {
        taken.insert(p.to.clone());
    }
    taken
}
