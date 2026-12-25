use super::*;
use crate::merge::MergeDecision;
use crate::providers::HostProviders;
use pyxis_core::container::{PACKS_DIR, pack_files};
use pyxis_core::store::{CONTAINER_FILE, HEADER_FILE};
use pyxis_core::vault::Algorithm;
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
    svc.create_synced_vault(password(), None, Some("low".into()), true)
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

#[test]
fn what_another_device_saved_is_offered_and_merged() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, laptop) = (tmp.path().join("Photos"), tmp.path().join("laptop"));
    let svc = unlocked(&dir);
    add(&svc, "old.txt", b"on both");
    fs::create_dir(&laptop).unwrap();
    sync(&dir, &laptop);
    add(&svc, "mine.txt", b"from here");
    svc.lock();
    let theirs = open(&laptop);
    add(&theirs, "theirs.txt", b"from there");
    theirs.lock();
    sync(&laptop, &dir);

    let svc = open(&dir);
    let status = svc.sync_status().unwrap().unwrap();
    assert_eq!((status.unread, status.others), (0, 1));
    let copies = svc.merge_copies().unwrap();
    // The folder of the other device is next to this one here.
    assert_eq!(copies.len(), 2, "{copies:?}");
    assert!(copies[0].is_other_device && !copies[0].needs_password);
    assert!(copies[1].is_folder && copies[1].modified.is_some());

    let preview = svc.open_merge(&copies[0].path, None).unwrap();
    assert!(preview.same_vault && !preview.nothing_new);
    assert_eq!(preview.added.len(), 1);
    svc.run_merge(&MergeDecision::default(), false).unwrap();
    assert_eq!(names(&svc), ["mine.txt", "old.txt", "theirs.txt"]);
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
fn missing_data_is_reported_as_not_synced() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("Photos");
    let svc = unlocked(&dir);
    add(&svc, "here.txt", b"here");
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
    let refused = svc.convert_vault(to, password(), true).unwrap_err();
    assert!(refused.message.contains("check it first"), "{refused:?}");
    assert!(!dest.exists());
}

#[test]
fn a_vault_is_copied_into_the_other_layout_and_back() {
    let tmp = tempfile::tempdir().unwrap();
    let dirs = ["synced", "single", "again"].map(|name| tmp.path().join(name));
    let mut svc = unlocked(&dirs[0]);
    add(&svc, "note.txt", b"text");
    for (n, dest) in dirs[1..].iter().enumerate() {
        let to = dest.display().to_string();
        let typo = Zeroizing::new("synced-test-pasa".into());
        let refused = svc.convert_vault(to.clone(), typo, true).unwrap_err();
        assert_eq!(refused.code, "wrong-password");
        assert!(!dest.exists());
        svc.convert_vault(to, password(), false).unwrap();
        assert_eq!(names(&svc), ["note.txt"], "the open vault stays open");
        svc.lock();
        svc = open(dest);
        assert_eq!(names(&svc), ["note.txt"]);
        let synced = svc.vault_details().unwrap().synced;
        assert_eq!(synced.map(|s| s.hide_used), [None, Some(false)][n]);
    }
}

#[test]
fn pyxis_os_refuses_the_layout_and_says_why() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("Photos");
    unlocked(&dir).lock();
    let os = AppService::new_with_pyxis_os(HostProviders::default(), true, None);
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
    is_refusal(os.create_synced_vault(password(), None, Some("low".into()), true));
    assert_eq!(fs::read_dir(&empty).unwrap().count(), 0);

    // A vault with a single file can't be turned into one either.
    os.create_vault(password(), None, Some("low".into()), Some(1024), Some(16))
        .unwrap();
    let to = tmp.path().join("copy").display().to_string();
    is_refusal(os.convert_vault(to, password(), true));
}
