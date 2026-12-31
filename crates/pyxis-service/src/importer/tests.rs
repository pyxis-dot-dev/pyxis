//! The safety ORDER of import + wipe, end to end, with real temp folders.

use super::*;
use pyxis_core::container::{Container, EntryKind};
use pyxis_core::vault::Algorithm;
use std::cell::Cell;
use std::fs;
use std::io::Write;

/// A vault + a folder of "originals" to import.
struct Setup {
    _tmp: tempfile::TempDir,
    vault: PathBuf,
    session: Session,
    src: PathBuf,
}

fn setup(files: &[(&str, &[u8])]) -> Setup {
    setup_in(files, |vault| {
        Container::create_for_tests(vault, b"testpass1", Algorithm::DEFAULT, 1024, 256).unwrap()
    })
}

fn setup_in(files: &[(&str, &[u8])], create: impl FnOnce(&Path) -> crate::CreatedVault) -> Setup {
    let tmp = tempfile::tempdir().unwrap();
    let vault = tmp.path().join("vault");
    fs::create_dir_all(&vault).unwrap();
    let (_header, key, lock, container) = create(&vault);
    let session = Session::new(vault.clone(), key, lock, container);
    let src = tmp.path().join("Trip");
    for (name, data) in files {
        let path = src.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }
    Setup {
        _tmp: tmp,
        vault,
        session,
        src,
    }
}

fn plan(s: &Setup) -> Vec<ImportItem> {
    crate::import::plan_folder_import(&s.src, "").unwrap().items
}

/// What's in the vault now: (name, contents), sorted.
fn vault_contents(s: &Setup) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in s.session.container_list().unwrap() {
        if entry.kind != EntryKind::File {
            continue;
        }
        let mut data = Vec::new();
        s.session.container_export(&entry.id, &mut data).unwrap();
        out.push((entry.name, data));
    }
    out.sort();
    out
}

/// A test `Hooks` with switches.
#[derive(Default)]
struct Fake {
    /// Stop (= Cancel) once this many entries were added.
    stop_after_added: Option<usize>,
    /// Stop as soon as the wipe phase reports progress.
    stop_in_wipe: bool,
    /// Remove every entry right after it is written (so the check fails).
    corrupt: bool,
    /// Append to this original right after its entry is written.
    touch: Option<PathBuf>,
    added: usize,
    stop: Cell<bool>,
    wipe_labels: Vec<String>,
    /// (reading, saving) label pairs passed to `wrap`, in order.
    read_labels: Vec<(String, String)>,
    /// (label, size) of every check before a wipe or delete.
    check_labels: Vec<(String, u64)>,
    /// Android: `content://` address -> file (what ContentResolver opens).
    origins: std::collections::HashMap<String, PathBuf>,
}

impl Hooks for Fake {
    fn wrap<'a>(
        &mut self,
        input: Box<dyn Read + 'a>,
        label: &str,
        saving_label: &str,
        _base: u64,
        _total: u64,
    ) -> Box<dyn Read + 'a> {
        self.read_labels
            .push((label.to_owned(), saving_label.to_owned()));
        input
    }
    fn check<'a>(
        &mut self,
        output: Box<dyn Write + 'a>,
        label: &str,
        size: u64,
    ) -> Box<dyn Write + 'a> {
        self.check_labels.push((label.to_owned(), size));
        output
    }
    fn stopped(&self) -> bool {
        self.stop.get()
    }
    fn written(&mut self, session: &Session, id: &EntryId) {
        if self.corrupt {
            session.container_delete(id).unwrap();
        }
        if let Some(path) = self.touch.take() {
            let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(b" and more").unwrap();
        }
    }
    fn added(&mut self, _id: &EntryId) {
        self.added += 1;
        if self.stop_after_added == Some(self.added) {
            self.stop.set(true);
        }
    }
    fn open_origin(&mut self, uri: &str) -> Result<File, String> {
        let path = self.origins.get(uri).ok_or("no such address")?;
        File::open(path).map_err(|e| e.to_string())
    }
    fn wiping(&mut self, label: &str, _done: u64, _total: u64) {
        if self.wipe_labels.last().map(String::as_str) != Some(label) {
            self.wipe_labels.push(label.to_owned());
        }
        if self.stop_in_wipe {
            self.stop.set(true);
        }
    }
}

fn run(s: &Setup, hooks: &mut Fake) -> (Imported, WipeReport) {
    let items = plan(s);
    let imported = import_into_session(&s.session, &items, After::Wipe, hooks);
    let report = wipe_originals(
        &s.session,
        &imported.candidates,
        std::slice::from_ref(&s.src),
        items.len(),
        imported.cancelled,
        hooks,
    );
    (imported, report)
}

#[test]
fn verified_imports_are_wiped_and_empty_folders_removed() {
    let s = setup(&[("day1/a.txt", b"alpha"), ("b.txt", b"bravo")]);
    let mut hooks = Fake::default();
    let (imported, report) = run(&s, &mut hooks);
    assert_eq!((imported.added, imported.errors.len()), (2, 0));
    assert_eq!((report.wiped, report.kept), (2, 0), "{report:?}");
    assert!(report.reasons.is_empty() && report.notes.is_empty());
    // Trip/day1 and Trip itself (the chosen root) were emptied and removed.
    assert_eq!(report.folders_removed, 2);
    assert!(!s.src.exists());
    assert_eq!(
        vault_contents(&s),
        [
            ("Trip/b.txt".to_owned(), b"bravo".to_vec()),
            ("Trip/day1/a.txt".to_owned(), b"alpha".to_vec())
        ]
    );
    assert_eq!(
        hooks.wipe_labels,
        [
            "Deleting originals [1/2] Trip/b.txt",
            "Deleting originals [2/2] Trip/day1/a.txt"
        ]
    );
    // Each file says when it is being written to disk, and is checked with
    // its own label and size before anything is wiped.
    assert_eq!(
        hooks.read_labels,
        [
            (
                "Encrypting [1/2] Trip/b.txt".to_owned(),
                "Writing [1/2] Trip/b.txt to disk\u{2026}".to_owned()
            ),
            (
                "Encrypting [2/2] Trip/day1/a.txt".to_owned(),
                "Writing [2/2] Trip/day1/a.txt to disk\u{2026}".to_owned()
            ),
        ]
    );
    assert_eq!(
        hooks.check_labels,
        [
            ("Checking [1/2] Trip/b.txt".to_owned(), 5),
            ("Checking [2/2] Trip/day1/a.txt".to_owned(), 5)
        ]
    );
}

#[test]
fn without_the_option_nothing_is_verified_or_wiped() {
    let s = setup(&[("a.txt", b"alpha")]);
    let items = plan(&s);
    let imported = import_into_session(&s.session, &items, After::Keep, &mut Fake::default());
    assert_eq!(imported.added, 1);
    assert!(imported.candidates.is_empty());
    assert_eq!(fs::read(s.src.join("a.txt")).unwrap(), b"alpha");
}

#[test]
fn a_failed_check_removes_the_entry_and_keeps_the_original() {
    let s = setup(&[("a.txt", b"alpha")]);
    let mut hooks = Fake {
        corrupt: true,
        ..Fake::default()
    };
    let (imported, report) = run(&s, &mut hooks);
    assert_eq!(imported.added, 0);
    assert_eq!(imported.errors.len(), 1);
    assert!(
        imported.errors[0].contains("original kept"),
        "{:?}",
        imported.errors
    );
    assert_eq!((report.wiped, report.kept), (0, 1));
    assert_eq!(fs::read(s.src.join("a.txt")).unwrap(), b"alpha");
    assert!(vault_contents(&s).is_empty(), "the bad entry is gone");
}

#[test]
fn cancel_during_the_import_wipes_nothing() {
    let s = setup(&[
        ("a.txt", b"alpha"),
        ("b.txt", b"bravo"),
        ("c.txt", b"charlie"),
    ]);
    let mut hooks = Fake {
        stop_after_added: Some(1),
        ..Fake::default()
    };
    let (imported, report) = run(&s, &mut hooks);
    assert!(imported.cancelled);
    assert_eq!(imported.added, 1);
    assert_eq!((report.wiped, report.kept), (0, 3));
    assert!(hooks.wipe_labels.is_empty(), "the wipe phase never started");
    for name in ["a.txt", "b.txt", "c.txt"] {
        assert!(s.src.join(name).is_file(), "{name} kept");
    }
    assert!(report.reasons.iter().any(|r| r.contains("cancelled")));
}

#[test]
fn cancel_during_the_wipe_phase_stops_between_files() {
    let s = setup(&[("a.txt", b"alpha"), ("b.txt", b"bravo")]);
    let mut hooks = Fake {
        stop_in_wipe: true,
        ..Fake::default()
    };
    let (_, report) = run(&s, &mut hooks);
    // The file being wiped is finished (never left half-overwritten); the
    // next one is kept.
    assert_eq!((report.wiped, report.kept), (1, 1));
    assert!(!s.src.join("a.txt").exists());
    assert_eq!(fs::read(s.src.join("b.txt")).unwrap(), b"bravo");
    assert_eq!(report.folders_removed, 0, "Trip still holds b.txt");
}

#[test]
fn a_file_that_changed_during_the_import_is_kept() {
    let s = setup(&[("a.txt", b"alpha"), ("b.txt", b"bravo")]);
    let mut hooks = Fake {
        touch: Some(s.src.join("a.txt")),
        ..Fake::default()
    };
    let (imported, report) = run(&s, &mut hooks);
    assert_eq!(imported.added, 2);
    assert_eq!((report.wiped, report.kept), (1, 1));
    assert_eq!(fs::read(s.src.join("a.txt")).unwrap(), b"alpha and more");
    assert!(
        report.reasons.iter().any(|r| r.contains("changed")),
        "{report:?}"
    );
    assert!(!s.src.join("b.txt").exists());
}

/// A sync app puts another version of the vault in place of ours.
fn replace_vault_file(s: &Setup) {
    let file = s.vault.join("vault.pxc");
    let mut other = fs::read(&file).unwrap();
    other[0] ^= 1;
    fs::write(s.vault.join("arriving"), other).unwrap();
    fs::rename(s.vault.join("arriving"), &file).unwrap();
}

#[test]
fn originals_are_kept_if_the_vault_file_was_replaced_after_the_import() {
    let s = setup(&[("a.txt", b"alpha"), ("b.txt", b"bravo")]);
    let items = plan(&s);
    let mut hooks = Fake::default();
    let imported = import_into_session(&s.session, &items, After::Wipe, &mut hooks);
    assert_eq!((imported.added, imported.candidates.len()), (2, 2));
    replace_vault_file(&s);

    let report = wipe_originals(
        &s.session,
        &imported.candidates,
        &[],
        items.len(),
        false,
        &mut hooks,
    );
    assert_eq!((report.wiped, report.kept), (0, 2), "{report:?}");
    assert!(report.reasons[0].contains("replaced"), "{report:?}");
    assert_eq!(fs::read(s.src.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(fs::read(s.src.join("b.txt")).unwrap(), b"bravo");
}

#[test]
fn a_file_replaced_after_the_import_is_kept() {
    let s = setup(&[("a.txt", b"alpha")]);
    let items = plan(&s);
    let mut hooks = Fake::default();
    let imported = import_into_session(&s.session, &items, After::Wipe, &mut hooks);
    // Same name and size, but a different file now.
    let path = s.src.join("a.txt");
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"ALPHA").unwrap();
    let report = wipe_originals(&s.session, &imported.candidates, &[], 1, false, &mut hooks);
    assert_eq!((report.wiped, report.kept), (0, 1), "{report:?}");
    assert_eq!(fs::read(&path).unwrap(), b"ALPHA");
}

#[cfg(unix)]
#[test]
fn a_hard_linked_original_is_kept() {
    let s = setup(&[("a.txt", b"alpha")]);
    let other = s.vault.parent().unwrap().join("elsewhere.txt");
    fs::hard_link(s.src.join("a.txt"), &other).unwrap();
    let (_, report) = run(&s, &mut Fake::default());
    assert_eq!((report.wiped, report.kept), (0, 1));
    assert!(report.reasons[0].contains("hard link"), "{report:?}");
    assert_eq!(fs::read(&other).unwrap(), b"alpha");
    assert_eq!(fs::read(s.src.join("a.txt")).unwrap(), b"alpha");
}

#[test]
fn files_inside_the_vault_folder_are_never_wiped() {
    // Picking the vault folder itself (or one holding it) with "delete
    // originals" on must not destroy the vault.
    let s = setup(&[]);
    let inside = s.vault.join("notes.txt");
    fs::write(&inside, b"in the vault folder").unwrap();
    let header = s.vault.join(pyxis_core::store::HEADER_FILE);
    fs::write(&header, b"header").unwrap();
    let items = crate::import::plan_folder_import(&s.vault, "")
        .unwrap()
        .items;
    assert!(!items.is_empty());
    let mut hooks = Fake::default();
    let imported = import_into_session(&s.session, &items, After::Wipe, &mut hooks);
    assert_eq!(imported.added, 0);
    assert!(imported.candidates.is_empty());
    assert!(
        imported
            .errors
            .iter()
            .all(|e| e.contains("inside this vault")),
        "{:?}",
        imported.errors
    );
    assert_eq!(fs::read(&header).unwrap(), b"header");
    assert_eq!(fs::read(&inside).unwrap(), b"in the vault folder");
    // Without wiping, importing such a file is allowed as before. Use
    // notes.txt: Windows locks the open vault's own files.
    let notes: Vec<_> = items
        .iter()
        .filter(|i| i.source.file_name() == Some("notes.txt".as_ref()))
        .cloned()
        .collect();
    assert_eq!(notes.len(), 1);
    let plain = import_into_session(&s.session, &notes, After::Keep, &mut hooks);
    assert_eq!(plain.added, 1);
}

/// Android picker: the file comes as an already open handle, and `source`
/// is only a label (it doesn't even exist on disk).
fn opened_item(s: &Setup, name: &str, data: &[u8]) -> ImportItem {
    let path = s.src.join(format!("picked-{name}"));
    fs::create_dir_all(&s.src).unwrap();
    fs::write(&path, data).unwrap();
    let file = File::open(&path).unwrap();
    // Gone from the disk: only the handle can still read it.
    fs::remove_file(&path).unwrap();
    ImportItem {
        source: PathBuf::from(format!("content-picked-{name}")),
        name: name.to_owned(),
        size: data.len() as u64,
        size_known: true,
        opened: Some(crate::import::OpenedFile::new(file)),
        origin: None,
        modified: None,
    }
}

#[test]
fn an_opened_handle_is_imported_without_a_path() {
    let s = setup(&[]);
    let items = [opened_item(&s, "beach.jpg", b"jpeg bytes")];
    let imported = import_into_session(&s.session, &items, After::Keep, &mut Fake::default());
    assert_eq!(
        (imported.added, imported.errors.len()),
        (1, 0),
        "{:?}",
        imported.errors
    );
    assert_eq!(
        vault_contents(&s),
        [("beach.jpg".to_owned(), b"jpeg bytes".to_vec())]
    );
    // The handle is used once: importing the same plan again fails cleanly.
    let again = import_into_session(&s.session, &items, After::Keep, &mut Fake::default());
    assert_eq!(again.added, 0);
    assert!(
        again.errors[0].contains("pick it again"),
        "{:?}",
        again.errors
    );
}

#[test]
fn an_opened_handle_is_never_wiped() {
    let s = setup(&[]);
    let items = [opened_item(&s, "a.jpg", b"x")];
    // Even if `verify` (= wipe) were asked for, nothing is imported or wiped.
    let imported = import_into_session(&s.session, &items, After::Wipe, &mut Fake::default());
    assert_eq!(imported.added, 0);
    assert!(imported.candidates.is_empty());
    assert!(
        imported.errors[0].contains("can't delete the original"),
        "{:?}",
        imported.errors
    );
    assert!(vault_contents(&s).is_empty());
}

#[test]
fn opened_files_compare_by_handle() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("f");
    fs::write(&path, b"1").unwrap();
    let a = crate::import::OpenedFile::new(File::open(&path).unwrap());
    let b = crate::import::OpenedFile::new(File::open(&path).unwrap());
    assert_eq!(a, a.clone());
    assert_ne!(a, b);
    assert!(a.take().is_some() && a.take().is_none());
}

// ---- Android: the plain delete (After::Delete) -------------------------------

/// Items with a `content://` origin (like a picked folder's files), and the
/// fake ContentResolver behind them.
fn origin_items(s: &Setup, hooks: &mut Fake) -> Vec<ImportItem> {
    let mut items = Vec::new();
    let mut names: Vec<_> = fs::read_dir(&s.src)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    for (n, name) in names.into_iter().enumerate() {
        let uri = format!("content://provider/document/{n}");
        hooks.origins.insert(uri.clone(), s.src.join(&name));
        items.push(ImportItem {
            source: PathBuf::from(format!("folder-file-{n}")),
            size: fs::metadata(s.src.join(&name)).unwrap().len(),
            size_known: true,
            name,
            opened: None,
            origin: Some(uri),
            modified: None,
        });
    }
    items
}

/// The app holding the originals: deletes unless told to refuse.
#[derive(Default)]
struct FakeProvider {
    origins: std::collections::HashMap<String, PathBuf>,
    refuse: Vec<String>,
    calls: Vec<String>,
}

impl Originals for FakeProvider {
    fn reopen(&mut self, item: &ImportItem) -> Result<Box<dyn Read>, AppError> {
        self.calls.push(format!("reopen {}", item.name));
        let path = &self.origins[item.origin.as_ref().unwrap()];
        Ok(Box::new(File::open(path).map_err(AppError::of)?))
    }
    fn delete_all(&mut self, items: &[&ImportItem]) -> Vec<Result<(), AppError>> {
        self.calls.push("delete all".into());
        items
            .iter()
            .map(|item| {
                self.calls.push(format!("delete {}", item.name));
                if self.refuse.contains(&item.name) {
                    return Err(AppError::kind(Problem::DeleteNotAllowed));
                }
                fs::remove_file(&self.origins[item.origin.as_ref().unwrap()]).map_err(AppError::of)
            })
            .collect()
    }
}

fn provider(hooks: &Fake) -> FakeProvider {
    FakeProvider {
        origins: hooks.origins.clone(),
        ..FakeProvider::default()
    }
}

fn left(s: &Setup) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(&s.src)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

#[test]
fn plain_delete_keeps_everything_if_the_vault_file_was_replaced() {
    let s = setup(&[("a.jpg", b"aaa"), ("b.jpg", b"bbbb")]);
    let mut hooks = Fake::default();
    let items = origin_items(&s, &mut hooks);
    let imported = import_into_session(&s.session, &items, After::Delete, &mut hooks);
    assert_eq!((imported.added, imported.candidates.len()), (2, 2));
    replace_vault_file(&s);
    let mut p = provider(&hooks);
    let report = delete_originals(
        &s.session,
        &imported.candidates,
        items.len(),
        false,
        &mut p,
        &mut hooks,
    );
    assert_eq!((report.deleted, report.kept), (0, 2), "{report:?}");
    assert_eq!(report.not_deleted[0].error.code, "vault-file-replaced");
    assert_eq!(p.calls, ["reopen a.jpg", "reopen b.jpg"]);
    assert_eq!(left(&s), ["a.jpg", "b.jpg"]);
}

#[test]
fn originals_are_kept_if_a_synced_vault_is_not_all_there() {
    use pyxis_core::container::{PACKS_DIR, ROOTS_DIR};
    for gone in [PACKS_DIR, ROOTS_DIR] {
        originals_are_kept_without(gone);
    }
}

fn originals_are_kept_without(folder: &str) {
    let s = setup_in(&[("a.jpg", b"aaa")], |vault| {
        let alg = Algorithm::DEFAULT;
        Container::create_packs_for_tests(vault, b"testpass1", alg, 1024, true).unwrap()
    });
    let mut hooks = Fake::default();
    let items = origin_items(&s, &mut hooks);
    let imported = import_into_session(&s.session, &items, After::Delete, &mut hooks);
    assert_eq!((imported.added, imported.candidates.len()), (1, 1));
    fs::remove_dir_all(s.vault.join(folder)).unwrap();
    let (mut p, left_before) = (provider(&hooks), left(&s));
    let candidates = &imported.candidates;
    let report = delete_originals(&s.session, candidates, 1, false, &mut p, &mut hooks);
    assert_eq!((report.deleted, report.kept), (0, 1), "{report:?}");
    let why = &report.not_deleted[0].error.message;
    assert!(why.contains("removed a file of the vault"), "{why}");
    assert_eq!(left(&s), left_before);
    let report = wipe_originals(&s.session, candidates, &[], 1, false, &mut hooks);
    assert_eq!((report.wiped, report.kept), (0, 1), "{report:?}");
    assert_eq!(left(&s), left_before);
}

#[test]
fn plain_delete_happens_only_after_every_file_is_imported_and_checked() {
    let s = setup(&[("a.jpg", b"aaa"), ("b.jpg", b"bbbb")]);
    let mut hooks = Fake::default();
    let items = origin_items(&s, &mut hooks);
    let imported = import_into_session(&s.session, &items, After::Delete, &mut hooks);
    assert_eq!((imported.added, imported.candidates.len()), (2, 2));
    // The import phase never deletes: both originals are still there.
    assert_eq!(left(&s), ["a.jpg", "b.jpg"]);
    let mut p = provider(&hooks);
    let report = delete_originals(
        &s.session,
        &imported.candidates,
        items.len(),
        false,
        &mut p,
        &mut hooks,
    );
    assert_eq!((report.deleted, report.kept), (2, 0));
    assert_eq!(report.deleted_files, ["a.jpg", "b.jpg"]);
    // Every original is re-read first, then all are deleted in ONE
    // request (one system prompt on Android).
    assert_eq!(
        p.calls,
        [
            "reopen a.jpg",
            "reopen b.jpg",
            "delete all",
            "delete a.jpg",
            "delete b.jpg"
        ]
    );
    assert!(left(&s).is_empty());
    assert_eq!(vault_contents(&s).len(), 2);
}

#[test]
fn plain_delete_never_touches_a_file_whose_check_failed() {
    let s = setup(&[("a.jpg", b"aaa"), ("b.jpg", b"bbbb")]);
    let mut hooks = Fake {
        corrupt: true,
        ..Fake::default()
    };
    let items = origin_items(&s, &mut hooks);
    let imported = import_into_session(&s.session, &items, After::Delete, &mut hooks);
    assert_eq!(imported.added, 0);
    assert!(imported.candidates.is_empty());
    let mut p = provider(&hooks);
    let report = delete_originals(
        &s.session,
        &imported.candidates,
        items.len(),
        false,
        &mut p,
        &mut hooks,
    );
    assert!(p.calls.is_empty(), "{:?}", p.calls);
    assert_eq!(
        (report.deleted, report.kept, report.not_imported),
        (0, 2, 2)
    );
    assert_eq!(left(&s), ["a.jpg", "b.jpg"]);
}

#[test]
fn plain_delete_keeps_a_changed_original_and_a_refused_one() {
    let s = setup(&[("a.jpg", b"aaa"), ("b.jpg", b"bbbb"), ("c.jpg", b"cc")]);
    let mut hooks = Fake::default();
    let items = origin_items(&s, &mut hooks);
    let imported = import_into_session(&s.session, &items, After::Delete, &mut hooks);
    assert_eq!(imported.candidates.len(), 3);
    // a.jpg changes after its import; the app holding c.jpg refuses.
    fs::write(s.src.join("a.jpg"), b"aaX").unwrap();
    let mut p = FakeProvider {
        refuse: vec!["c.jpg".into()],
        ..provider(&hooks)
    };
    let report = delete_originals(
        &s.session,
        &imported.candidates,
        items.len(),
        false,
        &mut p,
        &mut hooks,
    );
    assert_eq!((report.deleted, report.kept), (1, 2));
    assert_eq!(report.deleted_files, ["b.jpg"]);
    let codes: Vec<(&str, &str)> = report
        .not_deleted
        .iter()
        .map(|x| (x.file.as_str(), x.error.code))
        .collect();
    assert_eq!(
        codes,
        [
            ("a.jpg", "original-changed"),
            ("c.jpg", "delete-not-allowed")
        ]
    );
    assert!(!p.calls.contains(&"delete a.jpg".to_owned()));
    assert_eq!(left(&s), ["a.jpg", "c.jpg"]);
}

#[test]
fn plain_delete_after_cancel_deletes_nothing() {
    let s = setup(&[("a.jpg", b"aaa"), ("b.jpg", b"bbbb")]);
    let mut hooks = Fake {
        stop_after_added: Some(1),
        ..Fake::default()
    };
    let items = origin_items(&s, &mut hooks);
    let imported = import_into_session(&s.session, &items, After::Delete, &mut hooks);
    assert!(imported.cancelled);
    let mut p = provider(&hooks);
    let report = delete_originals(
        &s.session,
        &imported.candidates,
        items.len(),
        true,
        &mut p,
        &mut hooks,
    );
    assert!(p.calls.is_empty());
    assert_eq!((report.deleted, report.kept), (0, 2));
    assert!(
        report
            .not_deleted
            .iter()
            .all(|x| x.error.code == "cancelled")
    );
    assert_eq!(left(&s), ["a.jpg", "b.jpg"]);

    // Cancel during the delete phase stops before the next file.
    let s = setup(&[("a.jpg", b"aaa"), ("b.jpg", b"bbbb")]);
    let mut hooks = Fake {
        stop_in_wipe: true,
        ..Fake::default()
    };
    let items = origin_items(&s, &mut hooks);
    let imported = import_into_session(&s.session, &items, After::Delete, &mut hooks);
    let mut p = provider(&hooks);
    let report = delete_originals(
        &s.session,
        &imported.candidates,
        items.len(),
        false,
        &mut p,
        &mut hooks,
    );
    assert_eq!(report.deleted, 1, "the file in progress finishes");
    assert_eq!(report.not_deleted[0].error.code, "cancelled");
}

#[test]
fn plain_delete_needs_an_address_and_the_wipe_still_refuses_one() {
    let s = setup(&[("a.jpg", b"aaa")]);
    // A desktop path item: the plain delete can't handle it, so it isn't
    // even imported.
    let items = plan(&s);
    let imported = import_into_session(&s.session, &items, After::Delete, &mut Fake::default());
    assert_eq!(imported.added, 0);
    assert!(
        imported.errors[0].contains("can't be deleted on this device"),
        "{:?}",
        imported.errors
    );
    // An address item with the overwrite wipe: refused as before.
    let mut hooks = Fake::default();
    let items = origin_items(&s, &mut hooks);
    let imported = import_into_session(&s.session, &items, After::Wipe, &mut hooks);
    assert_eq!(imported.added, 0);
    assert!(
        imported.errors[0].contains("can't delete the original"),
        "{:?}",
        imported.errors
    );
    // Keep: imported through the address, nothing verified.
    let imported = import_into_session(&s.session, &items, After::Keep, &mut hooks);
    assert_eq!((imported.added, imported.candidates.len()), (1, 0));
    assert_eq!(left(&s), ["a.jpg"]);
}

#[test]
fn a_full_container_in_ask_first_mode_stops_the_import_and_says_why() {
    let big = vec![5u8; 100 * 1024];
    let s = setup(&[
        ("a.bin", &big),
        ("b.bin", &big),
        ("c.bin", &big),
        ("d.bin", &big),
    ]);
    s.session.set_auto_grow(false);
    let items = plan(&s);
    let imported = import_into_session(&s.session, &items, After::Keep, &mut Fake::default());
    assert!(imported.needs_growth);
    assert!(imported.added < 4, "{}", imported.added);
    // The failing file's reason, then one line for the rest; the files
    // after it were not tried (they would fail the same way).
    assert_eq!(imported.errors.len(), 2, "{:?}", imported.errors);
    assert!(imported.errors[1].starts_with("Import stopped: the container needs to grow first"));
    assert_eq!(vault_contents(&s).len(), imported.added);
}

#[test]
fn keep_batch_imports_multiple_files_handles_mid_batch_error_and_cancel() {
    let s = setup(&[
        ("one.txt", b"first"),
        ("two.txt", b"second"),
        ("three.txt", b"third"),
        ("four.txt", b"fourth"),
    ]);
    // Remove `two.txt` on disk after planning so it triggers a per-file open error
    // without blocking its siblings inside the same batch commit.
    let mut items = plan(&s);
    items.sort_by(|a, b| a.name.cmp(&b.name));
    fs::remove_file(s.src.join("two.txt")).unwrap();

    let gen0 = s.session.container_generation();
    let imported = import_into_session(&s.session, &items, After::Keep, &mut Fake::default());
    assert_eq!(imported.added, 3);
    assert_eq!(imported.errors.len(), 1, "{:?}", imported.errors);
    assert!(!imported.cancelled);
    // 3 files (excluding Trip/two.txt) committed in a single batch transaction.
    assert_eq!(s.session.container_generation(), gen0 + 1);
    assert_eq!(
        vault_contents(&s),
        [
            ("Trip/four.txt".into(), b"fourth".to_vec()),
            ("Trip/one.txt".into(), b"first".to_vec()),
            ("Trip/three.txt".into(), b"third".to_vec()),
        ]
    );

    // Mid-batch cancellation: trigger Cancel inside wrap() when streaming the 2nd item.
    let s2 = setup(&[("a.txt", b"aaa"), ("b.txt", b"bbb"), ("c.txt", b"ccc")]);
    let mut items2 = plan(&s2);
    items2.sort_by(|a, b| a.name.cmp(&b.name));
    struct CancelOnSecond {
        flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
        seen: usize,
    }
    struct CancelReader {
        flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }
    impl Read for CancelReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            self.flag.store(true, std::sync::atomic::Ordering::SeqCst);
            Err(io::Error::other("cancelled"))
        }
    }
    impl Hooks for CancelOnSecond {
        fn stopped(&self) -> bool {
            self.flag.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn wrap<'a>(
            &mut self,
            input: Box<dyn Read + 'a>,
            _label: &str,
            _saving_label: &str,
            _base: u64,
            _total: u64,
        ) -> Box<dyn Read + 'a> {
            self.seen += 1;
            if self.seen == 2 {
                return Box::new(CancelReader {
                    flag: std::sync::Arc::clone(&self.flag),
                });
            }
            input
        }
    }
    let mut cancel_hooks = CancelOnSecond {
        flag: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        seen: 0,
    };
    let imported2 = import_into_session(&s2.session, &items2, After::Keep, &mut cancel_hooks);
    assert!(imported2.cancelled);
    assert_eq!(imported2.added, 1);
    assert!(imported2.errors.is_empty(), "{:?}", imported2.errors);
    assert_eq!(
        vault_contents(&s2),
        [("Trip/a.txt".into(), b"aaa".to_vec())]
    );
}

// ---- Dates -------------------------------------------------------------------

#[test]
fn files_keep_their_dates_and_every_byte() {
    use crate::taken::tests::{exif, jpeg_with};
    use pyxis_core::container::Taken;
    let photo = jpeg_with(&exif(true, "2026:07:01 12:34:56", Some("+02:00")));
    let want = EntryDates {
        modified: Some(1_700_000_000),
        taken: Some(Taken {
            local: 1_782_909_296,
            offset_minutes: Some(120),
        }),
    };
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    // One by one, in a batch, and with the check before a wipe.
    for (names, after) in [
        (vec!["a.jpg"], After::Keep),
        (vec!["a.jpg", "b.jpg"], After::Keep),
        (vec!["a.jpg", "b.jpg"], After::Wipe),
    ] {
        let files: Vec<_> = names.iter().map(|name| (*name, &photo[..])).collect();
        let s = setup(&files);
        for name in &names {
            let file = File::options().write(true).open(s.src.join(name)).unwrap();
            file.set_modified(time).unwrap();
        }
        let imported = import_into_session(&s.session, &plan(&s), after, &mut Fake::default());
        assert_eq!(imported.added, names.len(), "{:?}", imported.errors);
        for entry in s.session.container_list().unwrap() {
            assert_eq!(entry.dates, want);
        }
        assert!(vault_contents(&s).iter().all(|(_, data)| *data == photo));
    }

    // The app that holds a picked file knows better than the open file.
    let s = setup(&[("a.jpg", &photo)]);
    let mut items = plan(&s);
    items[0].modified = Some(5);
    import_into_session(&s.session, &items, After::Keep, &mut Fake::default());
    let entry = &s.session.container_list().unwrap()[0];
    assert_eq!(
        (entry.dates.modified, entry.dates.taken),
        (Some(5), want.taken)
    );
}

/// What an app on Android gets from a server comes through a pipe.
#[cfg(unix)]
#[test]
fn a_pipe_is_imported_without_dates() {
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(b"from a server").unwrap();
    drop(writer);
    let s = setup(&[]);
    let mut item = opened_item(&s, "a.jpg", b"from a server");
    let file = File::from(std::os::fd::OwnedFd::from(reader));
    item.opened = Some(crate::import::OpenedFile::new(file));
    let imported = import_into_session(&s.session, &[item], After::Keep, &mut Fake::default());
    assert_eq!(imported.added, 1, "{:?}", imported.errors);
    let entry = &s.session.container_list().unwrap()[0];
    assert_eq!(entry.dates, EntryDates::default());
    assert!(entry.saved_at.is_some());
    assert_eq!(vault_contents(&s)[0].1, b"from a server");
}
