//! Importing a whole folder (with sub-folders) into the vault.
//!
//! This module only *plans* the import: it walks the folder on disk and makes
//! a list of "this file on disk becomes this entry name in the vault". The
//! actual encryption happens in `lib.rs`. Keeping the walk separate (and free
//! of Tauri) means we can unit-test it with ordinary temporary folders.
//!
//! Safety rules while walking:
//! * **Symlinks are never followed.** A symlink inside the picked folder could
//!   point anywhere (your whole home folder, `/`, or back at itself, which
//!   would loop forever). We ask each entry for its *own* type with
//!   `DirEntry::file_type()`, which does not follow links, and skip links.
//! * Only regular files are imported. Sockets, pipes and device files are
//!   skipped (reading a pipe could block forever).
//! * Depth is limited, so a pathological tree can't exhaust memory.
//! * Every resulting name goes through `vault::clean_entry_path`, the same
//!   validator that `seal_entry_stream` enforces.

use pyxis_core::container::is_reserved;
use pyxis_core::vault::clean_entry_path;
use std::fs;
use std::path::{Path, PathBuf};

/// How many folder levels below the picked folder we go.
pub const MAX_DEPTH: usize = 64;

/// One file to import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportItem {
    /// Where the file is on disk.
    pub source: PathBuf,
    /// Its name inside the vault, e.g. "Photos/Trip/day1/img.jpg".
    pub name: String,
    /// Size in bytes when we looked (used for the overall progress bar).
    pub size: u64,
    /// False when the length was not known in advance (a link download
    /// without Content-Length). Disk files always have this set.
    pub size_known: bool,
    /// Android: the file is already open (the picker gave a `content://`
    /// address, not a path; see mobile.rs). Then `source` is only a label
    /// and the importer reads this handle instead. Always `None` on a
    /// desktop.
    pub opened: Option<OpenedFile>,
    /// Android: the file's `content://` address (picker, share sheet or a
    /// file in a picked folder). Kept in memory only, never shown, logged
    /// or saved. Used to open a folder's files one at a time (when `opened`
    /// is `None`) and, with "delete originals (plain delete)", to re-check
    /// and delete the original after it is safely in the vault. Always
    /// `None` on a desktop.
    pub origin: Option<String>,
    /// Android: when the file was last changed (seconds since 1970), if the
    /// app that holds it says so. Otherwise the open file is asked.
    pub modified: Option<i64>,
}

/// A file handle opened before the import starts (Android picker). Taken
/// out exactly once by the importer. Two plans are equal only if they hold
/// the very same handle.
#[derive(Debug, Clone)]
pub struct OpenedFile(std::sync::Arc<std::sync::Mutex<Option<fs::File>>>);

impl OpenedFile {
    pub fn new(file: fs::File) -> OpenedFile {
        OpenedFile(std::sync::Arc::new(std::sync::Mutex::new(Some(file))))
    }

    /// The handle, the first time; `None` after that.
    pub fn take(&self) -> Option<fs::File> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

impl PartialEq for OpenedFile {
    fn eq(&self, other: &OpenedFile) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for OpenedFile {}

/// One file that couldn't be imported, explained like every other error
/// (`{code, message, hint, detail}`), plus which file: a label such as
/// "Picked file 2" (Android: the `content://` address is never shown).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FileProblem {
    pub file: String,
    #[serde(flatten)]
    pub error: crate::errors::AppError,
}

/// The plan for an import, plus everything we decided to leave out and why.
#[derive(Debug, Default, Clone)]
pub struct ImportPlan {
    pub items: Vec<ImportItem>,
    /// Human-readable notes like "link.jpg: symbolic link, skipped".
    pub skipped: Vec<String>,
    /// The folders the user picked or dropped (not single files). After a
    /// wipe, now-empty folders are removed up to (and including) these and
    /// never above them.
    pub roots: Vec<PathBuf>,
    /// Files left out with an explained error (Android picker: couldn't be
    /// opened or read). Empty on a computer.
    pub problems: Vec<FileProblem>,
}

/// Joins the folder the user is looking at (`prefix`, "" = top level) with a
/// relative name. Returns `None` if the result isn't a valid entry path.
///
/// The prefix comes from the web page, so it is untrusted: it's validated with
/// the same strict rules as every entry name.
pub fn join_prefix(prefix: &str, name: &str) -> Option<String> {
    let name = if prefix.is_empty() {
        clean_entry_path(name)
    } else {
        clean_entry_path(&format!("{prefix}/{name}"))
    };
    name.filter(|name| !is_reserved(name))
}

/// Checks a folder prefix sent by the page. "" means the top level.
pub fn check_prefix(prefix: &str) -> Result<(), String> {
    if prefix.is_empty() || clean_entry_path(prefix).is_some_and(|p| !is_reserved(&p)) {
        Ok(())
    } else {
        Err("That folder name isn't allowed.".into())
    }
}

/// Walks `root` and plans an import into the vault folder `prefix`.
///
/// Every file becomes `<prefix>/<root folder name>/<path inside root>`, so
/// picking `~/Pictures/Trip` while looking at `Photos` gives entries like
/// `Photos/Trip/day1/img.jpg`.
pub fn plan_folder_import(root: &Path, prefix: &str) -> Result<ImportPlan, String> {
    check_prefix(prefix)?;
    let root_name = root
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("That folder's name can't be used (it isn't valid UTF-8).")?;
    let base = join_prefix(prefix, root_name).ok_or("That folder's name isn't allowed.")?;

    let mut plan = ImportPlan {
        roots: vec![root.to_path_buf()],
        ..ImportPlan::default()
    };
    // An explicit stack instead of recursion: (folder on disk, its name in the
    // vault, depth). Rust has no protection against very deep recursion
    // blowing the stack, so a loop is the safer habit.
    let mut stack = vec![(root.to_path_buf(), base, 0usize)];

    while let Some((dir, vault_dir, depth)) = stack.pop() {
        let reader = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                plan.skipped
                    .push(format!("{vault_dir}: couldn't read folder ({e})"));
                continue;
            }
        };
        for item in reader {
            let item = match item {
                Ok(i) => i,
                Err(e) => {
                    plan.skipped.push(format!("{vault_dir}: {e}"));
                    continue;
                }
            };
            // Non-UTF-8 names (possible on Linux) can't be stored as text.
            let Some(file_name) = item.file_name().to_str().map(str::to_owned) else {
                plan.skipped.push(format!(
                    "{vault_dir}/{}: name isn't valid UTF-8, skipped",
                    item.file_name().to_string_lossy()
                ));
                continue;
            };
            let shown = format!("{vault_dir}/{file_name}");

            // `file_type()` describes the entry itself; a symlink reports
            // "symlink" here instead of whatever it points to.
            let file_type = match item.file_type() {
                Ok(t) => t,
                Err(e) => {
                    plan.skipped.push(format!("{shown}: {e}"));
                    continue;
                }
            };
            if file_type.is_symlink() {
                plan.skipped.push(format!(
                    "{shown}: symbolic link, skipped (links are never followed)"
                ));
                continue;
            }

            let Some(name) = clean_entry_path(&shown) else {
                plan.skipped
                    .push(format!("{shown}: name not allowed or too long"));
                continue;
            };

            if file_type.is_dir() {
                if depth + 1 > MAX_DEPTH {
                    plan.skipped.push(format!(
                        "{shown}: more than {MAX_DEPTH} folders deep, skipped"
                    ));
                } else {
                    stack.push((item.path(), name, depth + 1));
                }
            } else if file_type.is_file() {
                // `DirEntry::metadata` doesn't follow symlinks either.
                let size = item.metadata().map(|m| m.len()).unwrap_or(0);
                plan.items.push(ImportItem {
                    source: item.path(),
                    opened: None,
                    origin: None,
                    modified: None,
                    name,
                    size,
                    size_known: true,
                });
            } else {
                plan.skipped
                    .push(format!("{shown}: not a regular file, skipped"));
            }
        }
    }

    // Folder listing order is random-ish and differs per OS; sorting makes
    // imports (and tests) predictable.
    plan.items.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(plan)
}

/// Most paths we accept in one drop. Each one may be a whole folder tree,
/// so this is not a limit on files, just a sanity bound on the list itself.
pub const MAX_DROPPED_PATHS: usize = 10_000;

/// Plans the import of things dropped onto the window (drag and drop): a mix
/// of files and folders, all landing in the vault folder `prefix`.
///
/// * A dropped FILE becomes `<prefix>/<file name>`, like "Add files…".
/// * A dropped FOLDER becomes `<prefix>/<folder name>/...` with all its
///   sub-folders, exactly like "Add folder…" (same walker, same rules).
/// * A dropped symlink is skipped, never followed, like inside folders.
///
/// The paths come from the operating system's drop event, which Rust
/// receives directly (see `lib.rs`, `on_window_event`); the web page never
/// hands us a path.
pub fn plan_dropped(paths: &[PathBuf], prefix: &str) -> Result<ImportPlan, String> {
    check_prefix(prefix)?;
    let mut plan = ImportPlan::default();
    for path in paths.iter().take(MAX_DROPPED_PATHS) {
        let shown = path.display().to_string();
        // `symlink_metadata` describes the path ITSELF (a link stays a link),
        // just like `DirEntry::file_type` in the folder walker.
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => {
                plan.skipped.push(format!("{shown}: {e}"));
                continue;
            }
        };
        let kind = meta.file_type();
        if kind.is_symlink() {
            plan.skipped.push(format!(
                "{shown}: symbolic link, skipped (links are never followed)"
            ));
        } else if kind.is_dir() {
            match plan_folder_import(path, prefix) {
                Ok(mut sub) => {
                    plan.items.append(&mut sub.items);
                    plan.skipped.append(&mut sub.skipped);
                    plan.roots.append(&mut sub.roots);
                }
                Err(e) => plan.skipped.push(format!("{shown}: {e}")),
            }
        } else if kind.is_file() {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| join_prefix(prefix, n));
            match name {
                Some(name) => plan.items.push(ImportItem {
                    source: path.clone(),
                    opened: None,
                    origin: None,
                    modified: None,
                    name,
                    size: meta.len(),
                    size_known: true,
                }),
                None => plan.skipped.push(format!("{shown}: name not allowed")),
            }
        } else {
            plan.skipped
                .push(format!("{shown}: not a regular file, skipped"));
        }
    }
    if paths.len() > MAX_DROPPED_PATHS {
        // "1 more dropped item ignored" / "3 more dropped items ignored".
        let extra = paths.len() - MAX_DROPPED_PATHS;
        let items = if extra == 1 { "item" } else { "items" };
        plan.skipped.push(format!(
            "{extra} more dropped {items} ignored (at most {MAX_DROPPED_PATHS} at once)"
        ));
    }
    plan.items.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn dropped_files_and_folders_keep_their_structure() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("Trip");
        fs::create_dir_all(folder.join("day1")).unwrap();
        fs::write(folder.join("day1/b.png"), b"bb").unwrap();
        let file = tmp.path().join("single.jpg");
        fs::write(&file, b"abc").unwrap();
        let missing = tmp.path().join("gone.jpg");

        let plan = plan_dropped(&[folder, file, missing], "Photos").unwrap();
        assert_eq!(
            names(&plan),
            ["Photos/Trip/day1/b.png", "Photos/single.jpg"]
        );
        assert_eq!(plan.items[1].size, 3);
        assert_eq!(plan.skipped.len(), 1, "the missing path is reported");
        assert!(plan_dropped(&[], "../x").is_err(), "prefix checked");
    }

    #[cfg(unix)]
    #[test]
    fn a_dropped_symlink_is_not_followed() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("real.txt"), b"r").unwrap();
        symlink(tmp.path().join("real.txt"), tmp.path().join("link.txt")).unwrap();
        symlink(tmp.path(), tmp.path().join("dirlink")).unwrap();
        let plan = plan_dropped(
            &[tmp.path().join("link.txt"), tmp.path().join("dirlink")],
            "",
        )
        .unwrap();
        assert!(plan.items.is_empty());
        assert_eq!(plan.skipped.len(), 2);
    }

    fn names(plan: &ImportPlan) -> Vec<&str> {
        plan.items.iter().map(|i| i.name.as_str()).collect()
    }

    #[test]
    fn walks_nested_folders_with_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Trip");
        fs::create_dir_all(root.join("day1/morning")).unwrap();
        fs::create_dir_all(root.join("empty")).unwrap();
        fs::write(root.join("a.jpg"), b"aa").unwrap();
        fs::write(root.join("day1/b.png"), b"bbb").unwrap();
        fs::write(root.join("day1/morning/c.gif"), b"c").unwrap();

        let plan = plan_folder_import(&root, "Photos").unwrap();
        assert_eq!(
            names(&plan),
            [
                "Photos/Trip/a.jpg",
                "Photos/Trip/day1/b.png",
                "Photos/Trip/day1/morning/c.gif"
            ]
        );
        assert_eq!(plan.items[1].size, 3);
        assert!(plan.skipped.is_empty(), "{:?}", plan.skipped);

        // Top level: no prefix.
        let plan = plan_folder_import(&root, "").unwrap();
        assert_eq!(names(&plan)[0], "Trip/a.jpg");
    }

    #[test]
    fn bad_prefixes_are_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        for bad in ["../x", "/abs", "a//b", "a\\b", "a/"] {
            assert!(plan_folder_import(tmp.path(), bad).is_err(), "{bad}");
            assert!(check_prefix(bad).is_err());
        }
        assert!(check_prefix("").is_ok());
        assert!(check_prefix("Photos/2024").is_ok());
        assert_eq!(join_prefix("", "a.jpg").as_deref(), Some("a.jpg"));
        assert_eq!(join_prefix("P", "a.jpg").as_deref(), Some("P/a.jpg"));
        assert_eq!(join_prefix("P", ".."), None);
    }

    #[test]
    fn depth_limit_is_enforced() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("deep");
        let mut dir = root.clone();
        for _ in 0..(MAX_DEPTH + 3) {
            dir = dir.join("d");
        }
        // Names would get too long before the depth limit with long folder
        // names, so we use one-letter folders.
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("x.txt"), b"x").unwrap();
        fs::write(root.join("top.txt"), b"t").unwrap();

        let plan = plan_folder_import(&root, "").unwrap();
        assert_eq!(names(&plan), ["deep/top.txt"]);
        assert!(plan.skipped.iter().any(|s| s.contains("folders deep")));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_skipped_not_followed() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"s").unwrap();

        let root = tmp.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("real.txt"), b"r").unwrap();
        symlink(&outside, root.join("link-to-dir")).unwrap();
        symlink(outside.join("secret.txt"), root.join("link.txt")).unwrap();
        symlink(&root, root.join("loop")).unwrap(); // would loop forever if followed

        let plan = plan_folder_import(&root, "").unwrap();
        assert_eq!(names(&plan), ["root/real.txt"]);
        assert_eq!(
            plan.skipped
                .iter()
                .filter(|s| s.contains("symbolic link"))
                .count(),
            3
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_names_are_skipped_and_reported() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("r");
        fs::create_dir(&root).unwrap();
        fs::write(root.join(OsStr::from_bytes(b"bad\xff.jpg")), b"x").unwrap();
        fs::write(root.join("good.jpg"), b"x").unwrap();
        let plan = plan_folder_import(&root, "").unwrap();
        assert_eq!(names(&plan), ["r/good.jpg"]);
        assert!(plan.skipped[0].contains("UTF-8"));
    }

    #[test]
    fn names_with_backslashes_on_disk_are_skipped() {
        // On Linux a file name may contain '\'. Our rules don't allow it, so
        // the walker reports it instead of importing it under a bad name.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("r");
        fs::create_dir(&root).unwrap();
        if fs::write(root.join("we\\ird.jpg"), b"x").is_ok() {
            let plan = plan_folder_import(&root, "").unwrap();
            assert!(plan.items.is_empty());
            assert_eq!(plan.skipped.len(), 1);
        }
    }
}
