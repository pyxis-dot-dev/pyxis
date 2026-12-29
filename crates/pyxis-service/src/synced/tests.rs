use super::*;
use crate::merge::MergeDecision;
use crate::providers::{FilePickerProvider, HostProviders};
use pyxis_core::container::{PACKS_DIR, pack_files};
use pyxis_core::store::{CONTAINER_FILE, HEADER_FILE};
use pyxis_core::vault::{Algorithm, Layout};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;

const PASSWORD: &str = "synced-test-pass";

fn password() -> Zeroizing<String> {
    Zeroizing::new(PASSWORD.into())
}

fn service() -> Arc<AppService> {
    AppService::new(HostProviders::default())
}

/// Picks this folder.
struct Picks(PathBuf);

impl FilePickerProvider for Picks {
    fn pick_folder(&self, _title: Option<&str>) -> Result<Option<PathBuf>, AppError> {
        Ok(Some(self.0.clone()))
    }

    fn pick_file(
        &self,
        _title: Option<&str>,
        _filter_name: &str,
        _extensions: &[&str],
    ) -> Result<Option<PathBuf>, AppError> {
        Ok(None)
    }
}

fn that_picks(dir: &Path) -> HostProviders {
    HostProviders {
        picker: Arc::new(Picks(dir.to_path_buf())),
        ..HostProviders::default()
    }
}

/// A vault with small pages and a cheap password, unlocked.
fn unlocked(dir: &Path) -> Arc<AppService> {
    fs::create_dir(dir).unwrap();
    let (algorithm, password) = (Algorithm::DEFAULT, PASSWORD.as_bytes());
    let (_h, key, lock, c) =
        Container::create_packs_for_tests(dir, password, algorithm, 1024, true).unwrap();
    let svc = service();
    let session = Session::new(dir.to_path_buf(), key, lock, c);
    svc.install_session(session, crate::DrainOps::No);
    svc
}

fn open(dir: &Path) -> Arc<AppService> {
    let svc = service();
    svc.set_pending_folder(dir.to_path_buf()).unwrap();
    svc.unlock(password()).unwrap();
    svc
}

fn add(svc: &AppService, name: &str, data: &[u8]) {
    let session = svc.current_session().unwrap();
    let mut data = data;
    let len = data.len() as u64;
    session
        .container_add_from_reader(name, len, &mut data)
        .unwrap();
}

fn names(svc: &AppService) -> Vec<String> {
    let list = svc.current_session().unwrap().container_list().unwrap();
    let mut names: Vec<_> = list.into_iter().map(|e| e.name).collect();
    names.sort();
    names
}

/// Brings the files over that are not in `to` yet, as a sync app does.
fn sync(from: &Path, to: &Path) {
    let files = pack_files(from).unwrap().into_iter().map(|f| f.path);
    for file in files.chain([PathBuf::from(HEADER_FILE)]) {
        let target = to.join(&file);
        if !target.exists() {
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::copy(from.join(&file), target).unwrap();
        }
    }
}

#[test]
fn a_synced_vault_is_made_and_unlocked_and_says_what_it_can() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("Photos");
    fs::create_dir(&dir).unwrap();
    let svc = service();
    svc.set_pending_folder(dir.clone()).unwrap();
    svc.create_synced_vault(password(), None, Some("low".into()), true, false)
        .unwrap();
    add(&svc, "note.txt", b"text");
    svc.lock();

    assert!(!dir.join(CONTAINER_FILE).exists());
    let header = dir.join(HEADER_FILE);
    assert_eq!(crate::vault_dir_of_header(&header).unwrap(), dir);
    let svc = open(&dir);
    assert_eq!(names(&svc), ["note.txt"]);
    let info = svc.vault_info().unwrap();
    assert!(info.features.import && !info.features.grow && !info.features.rekey);
    assert_eq!(info.reserved_bytes, None);
    let details = svc.vault_details().unwrap();
    let synced = details.synced.unwrap();
    assert!(synced.hide_used && synced.used_bytes < synced.total_bytes);
    assert_eq!(details.page_count, None);
    assert_eq!(svc.vault_size().unwrap().bytes, synced.total_bytes);
    assert_eq!(svc.container_compaction_plan().unwrap(), None);
    assert!(svc.rekey_vault(password()).is_err());
    assert!(svc.grow_container(None).is_err());
    assert_eq!(names(&svc), ["note.txt"], "still open after the refusals");
}

fn edit(svc: &AppService, name: &str, data: &[u8]) {
    let session = svc.current_session().unwrap();
    let list = session.container_list().unwrap();
    let id = list.into_iter().find(|e| e.name == name).unwrap().id;
    session.container_replace_content(&id, data).unwrap();
}

/// A vault in the folder "Photos" to which "mine.txt" was added here and
/// "theirs.txt" on the laptop. "note.txt" was changed on both. Here, the vault
/// is still open.
fn saved_on_two_devices(tmp: &Path) -> (PathBuf, Arc<AppService>) {
    let (dir, laptop) = (tmp.join("Photos"), tmp.join("laptop"));
    let svc = unlocked(&dir);
    add(&svc, "note.txt", b"on both");
    fs::create_dir(&laptop).unwrap();
    sync(&dir, &laptop);
    let theirs = open(&laptop);
    add(&theirs, "theirs.txt", b"from there");
    edit(&theirs, "note.txt", b"changed there");
    theirs.lock();
    add(&svc, "mine.txt", b"from here");
    edit(&svc, "note.txt", b"changed here");
    sync(&laptop, &dir);
    (dir, svc)
}

#[test]
fn what_another_device_saved_is_merged_when_unlocking() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, svc) = saved_on_two_devices(tmp.path());
    svc.lock();
    let svc = open(&dir);
    let status = svc.sync_status().unwrap().unwrap();
    assert_eq!((status.unread, status.others), (0, 0));
    let names = names(&svc);
    assert_eq!(names.len(), 4, "{names:?}");
    let both: Vec<_> = (names.into_iter())
        .filter(|name| name.starts_with("note"))
        .collect();
    let mut both_kept = status.both_kept;
    both_kept.sort();
    assert_eq!(both_kept, both);
    // Not said again if only one of them is left, or the next time.
    let session = svc.current_session().unwrap();
    let list = session.container_list().unwrap();
    let id = list.iter().find(|e| e.name == both[0]).unwrap().id;
    session.container_delete(&id).unwrap();
    assert!(svc.sync_status().unwrap().unwrap().both_kept.is_empty());
}

#[test]
fn what_arrives_while_the_vault_is_open_is_offered() {
    let tmp = tempfile::tempdir().unwrap();
    let (_dir, svc) = saved_on_two_devices(tmp.path());
    assert_eq!(names(&svc), ["mine.txt", "note.txt"]);
    let status = svc.sync_status().unwrap().unwrap();
    assert_eq!((status.unread, status.others), (0, 1));
    let copies = svc.merge_copies().unwrap();
    // The folder of the other device is next to this one here.
    assert_eq!(copies.len(), 2, "{copies:?}");
    assert!(copies[0].is_other_device && !copies[0].needs_password);
    assert!(copies[1].is_folder && copies[1].modified.is_some());

    let preview = svc.open_merge(&copies[0].path, None).unwrap();
    assert!(preview.same_vault && !preview.nothing_new);
    assert_eq!((preview.added.len(), preview.conflicts.len()), (1, 1));
    svc.run_merge(&MergeDecision::default(), false).unwrap();
    assert_eq!(names(&svc).len(), 4);
    let status = svc.sync_status().unwrap().unwrap();
    assert_eq!(status.others, 0);
    assert!(
        !svc.merge_copies()
            .unwrap()
            .iter()
            .any(|c| c.is_other_device)
    );
}

#[test]
fn cleaning_up_makes_the_folder_smaller() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("Photos");
    let svc = unlocked(&dir);
    for i in 0..40u8 {
        add(&svc, &format!("{i:02}.txt"), &[i; 2000]);
    }
    let session = svc.current_session().unwrap();
    for file in session.container_list().unwrap().iter().skip(3) {
        session.container_delete(&file.id).unwrap();
    }
    let size = || -> u64 { pack_files(&dir).unwrap().iter().map(|f| f.bytes).sum() };
    let plan = svc.cleanup_details().unwrap().unwrap();
    assert_eq!((plan.current_bytes, plan.unread), (size(), 0));
    assert!(plan.proposed_bytes < plan.current_bytes / 2);

    let part = dir.join(format!("roots/{}.pxr", "5".repeat(32)));
    fs::write(&part, b"part of a file").unwrap();
    assert_eq!(svc.cleanup_details().unwrap().unwrap().unread, 0);
    svc.clean_up(true).unwrap();
    // It may still be on its way.
    assert!(part.exists());
    fs::remove_file(part).unwrap();
    assert!(size() <= plan.proposed_bytes + 40 * 1024);
    assert_eq!(names(&svc), ["00.txt", "01.txt", "02.txt"]);
    assert_eq!(svc.cleanup_details().unwrap(), None);
    svc.lock();
    assert_eq!(names(&open(&dir)).len(), 3);
}

#[test]
fn missing_data_is_reported_as_not_synced() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("Photos");
    let svc = unlocked(&dir);
    // More than half of a pack, so no later save puts it into another one.
    add(&svc, "here.txt", &[1; 9000]);
    let packs = |dir: &Path| -> HashSet<PathBuf> {
        fs::read_dir(dir.join(PACKS_DIR))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect()
    };
    let before = packs(&dir);
    add(&svc, "gone.txt", &[7; 20_000]);
    let new: Vec<_> = packs(&dir).difference(&before).cloned().collect();
    // Another save, so that no index is in the packs that get lost.
    add(&svc, "later.txt", b"later");
    svc.lock();
    for pack in new {
        fs::remove_file(pack).unwrap();
    }

    let svc = open(&dir);
    let status = svc.sync_status().unwrap().unwrap();
    let session = svc.current_session().unwrap();
    let gone = (session.container_list().unwrap().into_iter())
        .find(|e| e.name == "gone.txt")
        .unwrap();
    assert_eq!(status.missing, [store::to_hex(&gone.id)]);
    let read = session.with_container_res(|c| c.read(&gone.id));
    assert_eq!(read.unwrap_err().code, "not-synced");
    assert_eq!(
        session.check_saved(&gone.id).unwrap_err().code,
        "not-synced"
    );
    let report = svc.check_container().unwrap();
    assert!(!report.fully_ok && report.slots.is_empty());
    assert_eq!(report.sync.unwrap().missing, status.missing);
    assert_eq!(report.healthy.len(), 2);
    // Nothing is copied into a vault of the other kind and then missing.
    let dest = tmp.path().join("copy");
    let to = dest.display().to_string();
    let refused = svc
        .convert_vault(to, password(), Layout::SingleFile, false)
        .unwrap_err();
    assert!(
        refused.message.contains("let the sync finish"),
        "{refused:?}"
    );
    assert!(!dest.exists());
}

#[test]
fn a_vault_is_copied_into_the_other_layout_and_back() {
    let tmp = tempfile::tempdir().unwrap();
    let dirs = ["synced", "single", "again"].map(|name| tmp.path().join(name));
    let mut svc = unlocked(&dirs[0]);
    add(&svc, "note.txt", b"text");
    let shown = Layout::Packs { hide_used: false };
    for (dest, layout) in dirs[1..].iter().zip([Layout::SingleFile, shown]) {
        let to = dest.display().to_string();
        let typo = Zeroizing::new("synced-test-pasa".into());
        let refused = svc
            .convert_vault(to.clone(), typo, layout, false)
            .unwrap_err();
        assert_eq!(refused.code, "wrong-password");
        assert!(!dest.exists());
        svc.convert_vault(to, password(), layout, false).unwrap();
        assert_eq!(names(&svc), ["note.txt"], "the open vault stays open");
        svc.lock();
        svc = open(dest);
        assert_eq!(names(&svc), ["note.txt"]);
        let synced = svc.vault_details().unwrap().synced;
        let hide_used = synced.map(|s| Layout::Packs {
            hide_used: s.hide_used,
        });
        assert_eq!(hide_used.unwrap_or(Layout::SingleFile), layout);
    }
}

#[test]
fn a_large_vault_is_made_or_copied_from_another_one() {
    let tmp = tempfile::tempdir().unwrap();
    let [made, copy, usual] = ["made", "copy", "usual"].map(|name| tmp.path().join(name));
    let is_large = |svc: &AppService| svc.vault_details().unwrap().synced.unwrap().large;
    fs::create_dir(&made).unwrap();
    let svc = service();
    svc.set_pending_folder(made).unwrap();
    svc.create_synced_vault(password(), None, Some("low".into()), false, true)
        .unwrap();
    assert!(is_large(&svc));
    add(&svc, "note.txt", b"text");
    let layout = Layout::Packs { hide_used: false };
    for (dest, large) in [(copy, true), (usual, false)] {
        svc.convert_vault(dest.display().to_string(), password(), layout, large)
            .unwrap();
        let copy = open(&dest);
        assert_eq!((is_large(&copy), names(&copy).len()), (large, 1));
    }
}

/// A copy with a new master key, for when the old one may be known to others.
#[test]
fn a_synced_vault_gets_a_new_master_key_as_a_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, svc) = saved_on_two_devices(tmp.path());
    let new = tmp.path().join("new");
    let to = new.display().to_string();
    let layout = Layout::Packs { hide_used: true };
    let refused = svc.convert_vault(to.clone(), password(), layout, false);
    let refused = refused.unwrap_err();
    assert!(refused.message.contains("merge what other devices saved"));
    let other = svc.merge_copies().unwrap().remove(0);
    svc.open_merge(&other.path, None).unwrap();
    svc.run_merge(&MergeDecision::default(), false).unwrap();
    svc.convert_vault(to, password(), layout, false).unwrap();
    svc.lock();

    // A device saves in the old folder later on.
    let late = open(&dir);
    add(&late, "late.txt", b"late");
    late.lock();
    let svc = AppService::new(that_picks(&dir));
    svc.set_pending_folder(new).unwrap();
    svc.unlock(password()).unwrap();
    assert_eq!(names(&svc).len(), 4);
    let copy = svc.pick_merge_folder().unwrap().unwrap();
    assert!(copy.needs_password, "it has another key");
    let preview = svc.open_merge(&copy.path, Some(password())).unwrap();
    assert!(preview.same_vault && preview.complete);
    assert_eq!(preview.added, ["late.txt"]);

    // A single file has a rekey of its own.
    let single = tmp.path().join("single").display().to_string();
    let to = tmp.path().join("other").display().to_string();
    svc.convert_vault(single.clone(), password(), Layout::SingleFile, false)
        .unwrap();
    svc.lock();
    let svc = open(Path::new(&single));
    let refused = svc.convert_vault(to, password(), Layout::SingleFile, false);
    assert!(refused.unwrap_err().message.contains("use Rekey"));
}

#[test]
fn a_recovered_vault_says_what_it_does_not_have() {
    let tmp = tempfile::tempdir().unwrap();
    let recover = |svc: &AppService, dir: &Path, to: &str| {
        let to = tmp.path().join(to);
        fs::create_dir(&to).unwrap();
        let (from, to) = (dir.display().to_string(), to.display().to_string());
        svc.recover_container_into_dir(from, to, password(), password(), false)
            .unwrap()
    };
    let (dir, svc) = saved_on_two_devices(tmp.path());
    svc.lock();
    let report = recover(&service(), &dir, "recovered");
    assert_eq!(report.recovered.len(), 2);
    assert_eq!(report.sync.unwrap().others, 1);
    assert!(!report.dropped_keyfile);

    let (dir, keyfile) = (tmp.path().join("two factors"), tmp.path().join("my.key"));
    fs::create_dir(&dir).unwrap();
    fs::write(&keyfile, [7; 64]).unwrap();
    let svc = service();
    svc.set_pending_folder(dir.clone()).unwrap();
    svc.set_pending_keyfile_path(keyfile.clone()).unwrap();
    svc.create_synced_vault(password(), None, Some("low".into()), true, false)
        .unwrap();
    svc.lock();
    assert!(store::read_header(&dir).unwrap().requires_keyfile());
    let svc = service();
    svc.set_pending_keyfile_path(keyfile).unwrap();
    let report = recover(&svc, &dir, "one factor");
    assert!(report.dropped_keyfile);
    let sync = report.sync.unwrap();
    assert_eq!((sync.unread, sync.others, sync.missing.len()), (0, 0, 0));
    let new = store::read_header(&tmp.path().join("one factor")).unwrap();
    assert!(!new.requires_keyfile());
}

#[test]
fn pyxis_os_refuses_the_layout_and_says_why() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("Photos");
    unlocked(&dir).lock();
    let os = AppService::new_with_pyxis_os(that_picks(&dir), true, None);
    let is_refusal = |result: Result<(), AppError>| {
        let e = result.unwrap_err();
        assert_eq!(e.code, "not-on-this-device");
        assert!(e.message.contains("synced folder"), "{}", e.message);
    };
    os.set_pending_folder(dir.clone()).unwrap();
    is_refusal(os.unlock(password()));
    is_refusal(os.verify_password_readonly(password()));
    assert!(os.verified_source().is_none() && os.current_session().is_none());

    let empty = tmp.path().join("empty");
    fs::create_dir(&empty).unwrap();
    let into = |svc: &AppService| {
        let (from, to) = (dir.display().to_string(), empty.display().to_string());
        svc.recover_container_into_dir(from, to, password(), password(), false)
    };
    is_refusal(into(&os).map(drop));
    os.set_pending_folder(empty.clone()).unwrap();
    is_refusal(os.create_synced_vault(password(), None, Some("low".into()), true, false));
    assert_eq!(fs::read_dir(&empty).unwrap().count(), 0);

    // A vault with a single file can't be turned into one either.
    os.create_vault(password(), None, Some("low".into()), Some(1024), Some(16))
        .unwrap();
    let to = tmp.path().join("copy").display().to_string();
    let layout = Layout::Packs { hide_used: true };
    is_refusal(os.convert_vault(to, password(), layout, false));
    // Nor can one be merged into it.
    is_refusal(os.pick_merge_folder().map(drop));
}

#[test]
fn opening_that_takes_long_says_so_and_has_a_cancel_button() {
    #[derive(Default)]
    struct Shown(Mutex<Vec<Progress>>);
    impl EventSink for Shown {
        fn progress(&self, progress: Progress) {
            guard(&self.0).push(progress);
        }
    }
    let shown = Shown::default();
    with_opening(&shown, &|| false, |opening| (opening.progress)(16, 32));
    assert!(guard(&shown.0).is_empty(), "a quick one shows nothing");

    with_opening(&shown, &|| false, |opening| {
        std::thread::sleep(SAY_AFTER + Duration::from_millis(300));
        (opening.progress)(16, 32);
    });
    let shown: Vec<_> = (guard(&shown.0).iter())
        .map(|p| (p.done, p.total, p.cancellable))
        .collect();
    assert_eq!(shown, [(0, 0, true), (16, 32, true)]);
}
