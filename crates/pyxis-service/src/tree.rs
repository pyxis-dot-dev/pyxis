//! Android "Add folder…": planning the import of a folder the user picked
//! with the Storage Access Framework (ACTION_OPEN_DOCUMENT_TREE).
//!
//! Android gives us a tree address, not a path. Listing a folder is a call
//! into Kotlin (android-patches/PyxisPlugin.kt `listChildren`); everything
//! else, the walk itself and every rule, is here, free of Tauri and of
//! Android, so it is unit-tested on any computer with a fake folder tree.
//!
//! The rules match the desktop walk (import.rs `plan_folder_import`):
//! * Every file becomes `<prefix>/<picked folder>/<path inside it>`, and the
//!   whole name goes through `clean_entry_path` (the same validator the
//!   vault enforces). A display name with `/` in it is refused rather than
//!   turned into extra folders.
//! * An explicit stack, no recursion; at most [`import::MAX_DEPTH`] levels
//!   and [`MAX_TREE_ENTRIES`] entries (files + folders) in total.
//! * No cycles: a folder (by document id) is listed at most once, and a
//!   file id seen twice is imported once. SAF has no symlinks, but a
//!   provider can list the same document in two places.
//! * Virtual documents (FLAG_VIRTUAL_DOCUMENT, e.g. a Google Docs file) have
//!   no bytes of their own and are skipped.
//! * Nothing is opened here: each file is opened by Rust when the importer
//!   reaches it (`ImportItem::origin`), so a big folder doesn't hold
//!   thousands of open files.
//!
//! Problems (one per file or folder) use the usual `{code, message, hint,
//! detail}` form and name the file by its path in the vault, never by its
//! `content://` address.

// Only Android uses all of it (a computer's inbox simply stays empty).
#![cfg_attr(not(target_os = "android"), allow(dead_code))]

use crate::errors::AppError;
use crate::import::{self, FileProblem, ImportItem, ImportPlan};
use pyxis_core::problem::Problem;
use pyxis_core::vault::clean_entry_path;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::PathBuf;

/// Android's MIME type for a folder (DocumentsContract.Document.MIME_TYPE_DIR).
pub const DIR_MIME: &str = "vnd.android.document/directory";

/// DocumentsContract.Document.FLAG_VIRTUAL_DOCUMENT.
pub const FLAG_VIRTUAL_DOCUMENT: u32 = 1 << 9;

/// DocumentsContract.Document.FLAG_DIR_SUPPORTS_CREATE: files can be made in
/// this folder.
pub const FLAG_DIR_SUPPORTS_CREATE: u32 = 1 << 3;

/// The most files and folders one Add folder looks at.
pub const MAX_TREE_ENTRIES: usize = 20_000;

/// One entry of a folder listing, as Kotlin reports it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocChild {
    /// The document id (unique within the tree).
    pub id: String,
    /// Its `content://` address (opened later, never shown).
    pub uri: String,
    /// Its display name.
    pub name: String,
    #[serde(default)]
    pub mime: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub flags: u32,
    /// When it was last changed: milliseconds since 1970, 0 if unknown.
    #[serde(default)]
    pub modified: i64,
}

/// Lists one folder of the picked tree.
pub trait Lister {
    fn children(&mut self, folder_id: &str) -> Result<Vec<DocChild>, AppError>;
}

/// The limits of one walk (the constants above; tests use smaller ones).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_depth: usize,
    pub max_entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_depth: import::MAX_DEPTH,
            max_entries: MAX_TREE_ENTRIES,
        }
    }
}

fn problem(file: &str, kind: Problem, message: impl Into<String>) -> FileProblem {
    FileProblem {
        file: file.to_owned(),
        error: AppError::with(kind, message),
    }
}

/// Walks the picked tree (root folder `root_id`, called `root_name`) and
/// plans an import into `prefix`. `go_on` is called with the number of
/// entries looked at so far (for the progress bar), and can end the walk.
pub fn plan_tree_import(
    root_id: &str,
    root_name: &str,
    prefix: &str,
    lister: &mut dyn Lister,
    limits: Limits,
    go_on: &mut dyn FnMut(usize) -> Result<(), AppError>,
) -> Result<ImportPlan, AppError> {
    import::check_prefix(prefix)?;
    let base = (!root_name.contains('/'))
        .then(|| import::join_prefix(prefix, root_name))
        .flatten()
        .ok_or_else(|| {
            AppError::with(Problem::InvalidInput, "That folder's name isn't allowed.")
        })?;
    let mut plan = ImportPlan::default();
    let mut folders_seen = HashSet::from([root_id.to_owned()]);
    let mut files_seen = HashSet::new();
    let mut entries = 0usize;
    let mut stack = vec![(root_id.to_owned(), base, 0usize)];
    'walk: while let Some((folder_id, vault_dir, depth)) = stack.pop() {
        go_on(entries)?;
        let children = match lister.children(&folder_id) {
            Ok(c) => c,
            Err(e) => {
                plan.problems.push(FileProblem {
                    file: vault_dir.clone(),
                    error: e,
                });
                continue;
            }
        };
        for child in children {
            entries += 1;
            if entries > limits.max_entries {
                plan.problems.push(problem(
                    &vault_dir,
                    Problem::InvalidInput,
                    format!(
                        "The folder has more than {} files and folders; the rest was not imported.",
                        limits.max_entries
                    ),
                ));
                break 'walk;
            }
            go_on(entries)?;
            let shown = format!("{vault_dir}/{}", child.name);
            let name = (!child.name.contains('/'))
                .then(|| clean_entry_path(&shown))
                .flatten();
            let Some(name) = name else {
                plan.problems.push(problem(
                    &shown,
                    Problem::InvalidInput,
                    "Its name isn't allowed in the vault (or is too long); skipped.",
                ));
                continue;
            };
            if child.mime == DIR_MIME {
                if !folders_seen.insert(child.id.clone()) {
                    // Already listed elsewhere: a loop or an alias.
                    continue;
                }
                if depth + 1 > limits.max_depth {
                    plan.problems.push(problem(
                        &name,
                        Problem::InvalidInput,
                        format!("More than {} folders deep; skipped.", limits.max_depth),
                    ));
                } else {
                    stack.push((child.id, name, depth + 1));
                }
                continue;
            }
            if child.flags & FLAG_VIRTUAL_DOCUMENT != 0 {
                plan.problems.push(problem(
                    &name,
                    Problem::NotOnThisDevice,
                    "It is a virtual file (for example an online document) with no content of \
                     its own; skipped.",
                ));
                continue;
            }
            if !files_seen.insert(child.id.clone()) {
                continue;
            }
            let number = plan.items.len() + 1;
            plan.items.push(ImportItem {
                // Only a label; the file is opened through `origin`.
                source: PathBuf::from(format!("folder-file-{number}")),
                name,
                size: child.size,
                size_known: true,
                opened: None,
                origin: Some(child.uri),
                modified: (child.modified != 0).then(|| child.modified.div_euclid(1000)),
            });
        }
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A fake tree: folder id -> children.
    #[derive(Default)]
    struct Fake {
        folders: HashMap<String, Vec<DocChild>>,
        listed: Vec<String>,
        fail: HashSet<String>,
    }

    impl Fake {
        fn dir(mut self, id: &str, children: Vec<DocChild>) -> Fake {
            self.folders.insert(id.into(), children);
            self
        }
    }

    impl Lister for Fake {
        fn children(&mut self, folder_id: &str) -> Result<Vec<DocChild>, AppError> {
            self.listed.push(folder_id.into());
            if self.fail.contains(folder_id) {
                return Err(AppError::kind(Problem::PermissionDenied));
            }
            Ok(self.folders.get(folder_id).cloned().unwrap_or_default())
        }
    }

    fn file(id: &str, name: &str) -> DocChild {
        DocChild {
            id: id.into(),
            uri: format!("content://p/tree/root/document/{id}"),
            name: name.into(),
            mime: "image/jpeg".into(),
            size: 10,
            flags: 0,
            modified: 1_700_000_000_999,
        }
    }

    fn folder(id: &str, name: &str) -> DocChild {
        DocChild {
            mime: DIR_MIME.into(),
            size: 0,
            ..file(id, name)
        }
    }

    fn plan(fake: &mut Fake, prefix: &str, limits: Limits) -> ImportPlan {
        plan_tree_import("root", "Camera", prefix, fake, limits, &mut |_| Ok(())).unwrap()
    }

    fn names(plan: &ImportPlan) -> Vec<&str> {
        let mut v: Vec<&str> = plan.items.iter().map(|i| i.name.as_str()).collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn the_structure_is_kept_under_prefix_and_folder_name() {
        let mut fake = Fake::default()
            .dir("root", vec![file("1", "a.jpg"), folder("d", "2024")])
            .dir("d", vec![file("2", "b.mp4"), folder("e", "Trip")])
            .dir("e", vec![file("3", "c.jpg")]);
        let p = plan(&mut fake, "Photos", Limits::default());
        assert_eq!(
            names(&p),
            [
                "Photos/Camera/2024/Trip/c.jpg",
                "Photos/Camera/2024/b.mp4",
                "Photos/Camera/a.jpg"
            ]
        );
        assert!(p.problems.is_empty() && p.roots.is_empty());
        // Opened later through the address; nothing is open now.
        for item in &p.items {
            assert!(item.opened.is_none());
            assert!(item.origin.as_deref().unwrap().starts_with("content://"));
            assert_eq!(item.modified, Some(1_700_000_000));
        }
        // The top level too.
        let mut fake = Fake::default().dir("root", vec![file("1", "a.jpg")]);
        assert_eq!(
            names(&plan(&mut fake, "", Limits::default())),
            ["Camera/a.jpg"]
        );
    }

    #[test]
    fn bad_names_are_reported_not_fixed() {
        let mut fake = Fake::default().dir(
            "root",
            vec![
                file("1", ".."),
                file("2", "a/b.jpg"),
                file("3", "back\\slash.jpg"),
                file("4", "ctl\u{7}.jpg"),
                file("5", ""),
                file("6", "ok.jpg"),
                folder("7", "."),
            ],
        );
        let p = plan(&mut fake, "", Limits::default());
        assert_eq!(names(&p), ["Camera/ok.jpg"]);
        assert_eq!(p.problems.len(), 6);
        assert!(p.problems.iter().all(|x| x.error.code == "invalid-input"));
        // The folder "." was never listed.
        assert_eq!(fake.listed, ["root"]);
        // A picked folder with an unusable name is refused as a whole.
        let e = plan_tree_import(
            "root",
            "..",
            "",
            &mut Fake::default(),
            Limits::default(),
            &mut |_| Ok(()),
        )
        .unwrap_err();
        assert_eq!(e.code, "invalid-input");
        assert!(
            plan_tree_import(
                "root",
                "ok",
                "../x",
                &mut Fake::default(),
                Limits::default(),
                &mut |_| Ok(())
            )
            .is_err()
        );
    }

    #[test]
    fn cycles_and_aliases_are_walked_once() {
        let mut fake = Fake::default()
            .dir("root", vec![folder("d", "A"), file("1", "x.jpg")])
            // "d" lists the root and itself again, plus the same file.
            .dir(
                "d",
                vec![
                    folder("root", "loop"),
                    folder("d", "self"),
                    file("1", "x2.jpg"),
                ],
            );
        let p = plan(&mut fake, "", Limits::default());
        assert_eq!(fake.listed, ["root", "d"]);
        assert_eq!(p.items.len(), 1);
    }

    #[test]
    fn depth_and_entry_limits_hold() {
        // A chain root -> 1 -> 2 -> ... -> 10, one file at each level.
        let mut fake = Fake::default();
        for level in 0..10 {
            let id = if level == 0 {
                "root".to_string()
            } else {
                level.to_string()
            };
            fake = fake.dir(
                &id,
                vec![
                    folder(&(level + 1).to_string(), "d"),
                    file(&format!("f{level}"), "f.jpg"),
                ],
            );
        }
        let p = plan(
            &mut fake,
            "",
            Limits {
                max_depth: 3,
                max_entries: 1000,
            },
        );
        assert_eq!(p.items.len(), 4, "levels 0..=3");
        assert_eq!(p.problems.len(), 1);
        assert!(p.problems[0].error.message.contains("3 folders deep"));

        let mut fake = Fake::default().dir(
            "root",
            (0..50)
                .map(|n| file(&n.to_string(), &format!("{n}.jpg")))
                .collect(),
        );
        let mut counted = 0;
        let p = plan_tree_import(
            "root",
            "Camera",
            "",
            &mut fake,
            Limits {
                max_depth: 5,
                max_entries: 20,
            },
            &mut |n| {
                counted = n;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(p.items.len(), 20);
        assert_eq!(counted, 20);
        assert!(p.problems[0].error.message.contains("more than 20"));
    }

    #[test]
    fn the_walk_ends_when_it_is_cancelled() {
        let mut fake = Fake::default()
            .dir("root", vec![folder("a", "A"), folder("b", "B")])
            .dir("a", vec![])
            .dir("b", vec![]);
        let mut calls = 0;
        let e = plan_tree_import(
            "root",
            "Camera",
            "",
            &mut fake,
            Limits::default(),
            &mut |_| {
                calls += 1;
                // Twice for the entries, and once for each folder.
                match calls {
                    ..=4 => Ok(()),
                    _ => Err(AppError::kind(Problem::Cancelled)),
                }
            },
        )
        .unwrap_err();
        assert_eq!(e.code, "cancelled");
        assert_eq!(fake.listed, ["root", "b"]);
    }

    #[test]
    fn virtual_documents_and_unreadable_folders_are_reported() {
        let mut fake = Fake::default().dir(
            "root",
            vec![
                DocChild {
                    flags: FLAG_VIRTUAL_DOCUMENT,
                    mime: "application/vnd.google-apps.document".into(),
                    ..file("1", "Notes")
                },
                folder("locked", "Private"),
                file("2", "ok.jpg"),
            ],
        );
        fake.fail.insert("locked".into());
        let p = plan(&mut fake, "", Limits::default());
        assert_eq!(names(&p), ["Camera/ok.jpg"]);
        let codes: Vec<(&str, &str)> = p
            .problems
            .iter()
            .map(|x| (x.file.as_str(), x.error.code))
            .collect();
        assert!(
            codes.contains(&("Camera/Notes", "not-on-this-device")),
            "{codes:?}"
        );
        assert!(
            codes.contains(&("Camera/Private", "permission-denied")),
            "{codes:?}"
        );
        // No content:// address in any problem.
        assert!(
            p.problems
                .iter()
                .all(|x| !format!("{x:?}").contains("content://"))
        );
    }

    #[test]
    fn the_same_names_as_a_desktop_folder_import() {
        // The desktop walk on a real folder and the tree walk on the same
        // layout give the same entry names.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("Camera");
        std::fs::create_dir_all(root.join("2024/Trip")).unwrap();
        std::fs::write(root.join("a.jpg"), b"x").unwrap();
        std::fs::write(root.join("2024/b.mp4"), b"x").unwrap();
        std::fs::write(root.join("2024/Trip/c.jpg"), b"x").unwrap();
        let desktop = import::plan_folder_import(&root, "Photos").unwrap();
        let mut fake = Fake::default()
            .dir("root", vec![file("1", "a.jpg"), folder("d", "2024")])
            .dir("d", vec![file("2", "b.mp4"), folder("e", "Trip")])
            .dir("e", vec![file("3", "c.jpg")]);
        let android = plan(&mut fake, "Photos", Limits::default());
        assert_eq!(names(&desktop), names(&android));
    }
}
