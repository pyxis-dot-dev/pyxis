use super::*;
use crate::providers::{EventSink, FilePickerProvider, HostProviders};
use crate::{DrainOps, Progress};
use pyxis_core::container::Container;
use pyxis_core::store::{CONTAINER_FILE, HEADER_FILE};
use pyxis_core::vault::Algorithm;
use std::sync::Mutex;

const PASSWORD: &str = "merge-test-pass";

#[derive(Default)]
struct Events {
    labels: Mutex<Vec<String>>,
    /// What to do as soon as the comparison starts.
    on_compare: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl EventSink for Events {
    fn progress(&self, p: Progress) {
        if p.label == COMPARE_LABEL
            && let Some(act) = guard(&self.on_compare).take()
        {
            act();
        }
        guard(&self.labels).push(p.label);
    }
}

#[derive(Default)]
struct Picks(Mutex<Option<PathBuf>>);

impl FilePickerProvider for Picks {
    fn pick_folder(&self, _title: Option<&str>) -> Result<Option<PathBuf>, AppError> {
        Ok(guard(&self.0).take())
    }

    fn pick_file(
        &self,
        _title: Option<&str>,
        _filter_name: &str,
        _extensions: &[&str],
    ) -> Result<Option<PathBuf>, AppError> {
        Ok(guard(&self.0).take())
    }
}

fn create(dir: &Path, password: &str) -> (vault::VaultKey, store::VaultLock, Container) {
    fs::create_dir(dir).unwrap();
    let alg = Algorithm::DEFAULT;
    let (_h, key, lock, c) =
        Container::create_for_tests(dir, password.as_bytes(), alg, 1024, 16).unwrap();
    (key, lock, c)
}

/// The vault "Photos" is unlocked, and "Photos (my version)" next to it is a
/// copy of it, as another device has it.
struct Setup {
    tmp: tempfile::TempDir,
    svc: Arc<AppService>,
    events: Arc<Events>,
    picks: Arc<Picks>,
    key: vault::VaultKey,
}

impl Setup {
    fn new() -> Setup {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("Photos");
        let copy = tmp.path().join("Photos (my version)");
        let (key, lock, mut c) = create(&dir, PASSWORD);
        c.add(&lock, "note.txt", b"first").unwrap();
        fs::create_dir(&copy).unwrap();
        for file in [HEADER_FILE, CONTAINER_FILE] {
            fs::copy(dir.join(file), copy.join(file)).unwrap();
        }
        let (events, picks) = (Arc::new(Events::default()), Arc::new(Picks::default()));
        let svc = AppService::new(HostProviders {
            events: events.clone(),
            picker: picks.clone(),
            ..HostProviders::default()
        });
        svc.install_session(Session::new(dir, key.duplicate(), lock, c), DrainOps::No);
        Setup {
            tmp,
            svc,
            events,
            picks,
            key,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    /// Changes the copy as the other device would.
    fn on_the_copy(&self, f: impl FnOnce(&mut Container, &store::VaultLock)) {
        let dir = self.path("Photos (my version)");
        let lock = store::VaultLock::try_exclusive(&dir).unwrap().unwrap();
        let mut c = Container::open(&dir, self.key.duplicate(), &lock).unwrap();
        c.set_auto_grow(true);
        f(&mut c, &lock);
    }

    /// The copy as a sync app leaves it in the vault's folder.
    fn conflict_copy(&self) -> String {
        let to = self.path("Photos").join("vault.sync-conflict.pxc");
        let from = self.path("Photos (my version)").join(CONTAINER_FILE);
        fs::copy(from, &to).unwrap();
        to.display().to_string()
    }

    fn files(&self) -> Vec<(String, Vec<u8>)> {
        self.svc
            .with_session(|s| {
                let mut files: Vec<_> = (s.container_list()?.into_iter())
                    .map(|e| {
                        let data = s.with_container_res(|c| Ok(c.read(&e.id)?.to_vec()));
                        (e.name, data.unwrap())
                    })
                    .collect();
                files.sort();
                Ok(files)
            })
            .unwrap()
    }
}

#[test]
fn copies_next_to_the_vault_are_found_and_merged() {
    let s = Setup::new();
    s.on_the_copy(|c, lock| {
        c.add(lock, "new.txt", b"new").unwrap();
    });
    // Neither of these is a copy of this vault.
    drop(create(&s.path("Other"), "another password"));
    fs::create_dir(s.path("Not a vault")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(s.path("Photos"), s.path("Link to it")).unwrap();
    let file = s.conflict_copy();

    let copies = s.svc.merge_copies().unwrap();
    let names: Vec<_> = copies.iter().map(|c| (&*c.name, c.is_folder)).collect();
    assert_eq!(
        names,
        [
            ("vault.sync-conflict.pxc", false),
            ("Photos (my version)", true)
        ]
    );
    assert!(copies.iter().all(|c| !c.needs_password));
    assert!(copies.iter().all(|c| c.modified.is_some()));

    let preview = s.svc.open_merge(&file, None).unwrap();
    assert_eq!(preview.added, ["new.txt"]);
    assert!(preview.same_vault && preview.complete && !preview.nothing_new);
    s.svc.run_merge(&MergeDecision::default(), false).unwrap();
    assert_eq!(
        s.files(),
        [
            ("new.txt".into(), b"new".to_vec()),
            ("note.txt".into(), b"first".to_vec()),
        ]
    );
    // The progress bar went up, and is gone.
    let labels = guard(&s.events.labels).clone();
    assert!(labels.contains(&MERGE_LABEL.to_owned()));
    assert_eq!(labels.last().unwrap(), "");
    // It is done, so there is nothing to run again.
    assert!(s.svc.run_merge(&MergeDecision::default(), false).is_err());

    let folder = &s.svc.merge_copies().unwrap()[1].path;
    assert!(s.svc.open_merge(folder, None).unwrap().nothing_new);

    let elsewhere = s.path("Other").display().to_string();
    let refused = s.svc.open_merge(&elsewhere, None).unwrap_err();
    assert_eq!(refused.code, "not-found", "only copies that were offered");
}

#[test]
fn the_user_decides_which_version_stays() {
    let s = Setup::new();
    let id = s.svc.with_session(|s| s.container_list()).unwrap()[0].id;
    s.on_the_copy(|c, lock| c.replace_content(lock, &id, b"theirs").unwrap());
    let session = s.svc.current_session().unwrap();
    session.container_replace_content(&id, b"ours!").unwrap();
    guard(&session.pending_image_thumbs).insert(id, Arc::new(Zeroizing::new(vec![1])));

    let path = s.svc.merge_copies().unwrap()[0].path.clone();
    let preview = s.svc.open_merge(&path, None).unwrap();
    let [conflict] = &preview.conflicts[..] else {
        panic!("{preview:?}")
    };
    assert_eq!((conflict.ours.size, conflict.theirs.size), (5, 6));
    let stranger = MergeDecision {
        delete: vec![conflict.id.clone()],
        ..MergeDecision::default()
    };
    assert_eq!(
        s.svc.run_merge(&stranger, false).unwrap_err().code,
        "invalid-input"
    );
    let theirs = MergeDecision {
        keep_theirs: vec![conflict.id.clone()],
        ..MergeDecision::default()
    };
    s.svc.run_merge(&theirs, false).unwrap();
    assert_eq!(s.files(), [("note.txt".into(), b"theirs".to_vec())]);
    assert!(
        guard(&session.pending_image_thumbs).is_empty(),
        "a preview of the old content could still be saved"
    );
}

#[test]
fn a_preview_saved_in_between_does_not_stop_the_merge() {
    let s = Setup::new();
    s.on_the_copy(|c, lock| {
        c.add(lock, "new.txt", b"new").unwrap();
    });
    let id = s.svc.with_session(|s| s.container_list()).unwrap()[0].id;
    let path = s.conflict_copy();
    s.svc.open_merge(&path, None).unwrap();
    let session = s.svc.current_session().unwrap();
    session.container_set_thumbnail(&id, b"preview").unwrap();
    s.svc.run_merge(&MergeDecision::default(), false).unwrap();
    assert_eq!(s.files().len(), 2);
    assert!(session.container_thumbnail(&id).unwrap().is_some());
}

#[test]
fn a_comparison_stops_when_the_page_moves_on() {
    let s = Setup::new();
    let path = s.conflict_copy();
    let during_the_next_comparison = |act: fn(&AppService)| {
        let svc = Arc::downgrade(&s.svc);
        *guard(&s.events.on_compare) = Some(Box::new(move || act(&svc.upgrade().unwrap())));
    };
    let is_open = || {
        guard(&s.svc.current_session().unwrap().merge)
            .open
            .is_some()
    };

    during_the_next_comparison(AppService::close_merge);
    let stopped = s.svc.open_merge(&path, None).unwrap_err();
    assert_eq!(stopped.code, "cancelled");
    assert!(!is_open(), "the key of the other copy would stay in memory");

    s.svc.open_merge(&path, None).unwrap();
    assert!(is_open());

    during_the_next_comparison(AppService::lock);
    let locked = s.svc.open_merge(&path, None).unwrap_err();
    assert_eq!(locked.code, "vault-locked");
}

#[test]
fn a_merge_that_needs_room_asks_and_then_grows() {
    let s = Setup::new();
    s.on_the_copy(|c, lock| {
        c.add(lock, "large", &vec![7; 40_000]).unwrap();
    });
    let path = s.conflict_copy();
    s.svc.open_merge(&path, None).unwrap();
    let session = s.svc.current_session().unwrap();
    session.set_auto_grow(false);
    guard(&s.svc.settings).container_grow = crate::config::ContainerGrow::Ask;
    let e = s
        .svc
        .run_merge(&MergeDecision::default(), false)
        .unwrap_err();
    assert_eq!(e.code, "container-needs-growth");
    assert!(e.growth.is_some());
    assert_eq!(s.files().len(), 1);
    s.svc.run_merge(&MergeDecision::default(), true).unwrap();
    assert_eq!(s.files().len(), 2);
    assert!(!session.auto_grow(), "only for this merge");
}

#[test]
fn a_picked_vault_is_opened_with_its_own_password() {
    let s = Setup::new();
    let (_, lock, mut c) = create(&s.path("Other"), "another password");
    c.add(&lock, "theirs.txt", b"x").unwrap();
    drop((c, lock));

    let pick = |name: &str| {
        *guard(&s.picks.0) = Some(s.path(name));
        s.svc.pick_merge_folder()
    };
    fs::create_dir(s.path("empty")).unwrap();
    assert_eq!(pick("empty").unwrap_err().code, "invalid-input");
    assert_eq!(pick("Photos").unwrap_err().code, "invalid-input");
    assert!(s.svc.pick_merge_folder().unwrap().is_none(), "cancelled");

    let copy = pick("Other").unwrap().unwrap();
    assert!(copy.needs_password && !copy.needs_keyfile);
    let open = |password: &str| {
        let password = Some(Zeroizing::new(password.to_owned()));
        s.svc.open_merge(&copy.path, password)
    };
    assert_eq!(open("wrong password").unwrap_err().code, "wrong-password");
    let preview = open("another password").unwrap();
    assert!(!preview.same_vault);
    assert_eq!(preview.added, ["theirs.txt"]);
    s.svc.run_merge(&MergeDecision::default(), false).unwrap();
    assert_eq!(s.files().len(), 2);
}

#[test]
fn the_keyfile_of_the_other_vault_is_only_for_it() {
    let s = Setup::new();
    let keyfile = s.path("usb.key");
    fs::write(&keyfile, [7; 64]).unwrap();
    let digest = pyxis_core::recovery::keyfile_digest_path(&keyfile).unwrap();
    let dir = s.path("Other");
    fs::create_dir(&dir).unwrap();
    let low = pyxis_core::kdf::Strength::Low.params();
    let (password, alg) = (b"another password", Algorithm::DEFAULT);
    let no_progress = &mut |_, _| {};
    drop(
        Container::create_with_keyfile(
            &dir,
            password,
            Some(&digest),
            alg,
            low,
            1024,
            16,
            no_progress,
            &|| false,
        )
        .unwrap(),
    );

    *guard(&s.picks.0) = Some(dir);
    let copy = s.svc.pick_merge_folder().unwrap().unwrap();
    assert!(copy.needs_password && copy.needs_keyfile);
    let open = || {
        let password = Some(Zeroizing::new("another password".to_owned()));
        s.svc.open_merge(&copy.path, password)
    };
    // One that was chosen elsewhere, such as on the settings page.
    s.svc.set_pending_keyfile_path(keyfile.clone()).unwrap();
    assert_eq!(open().unwrap_err().code, "keyfile-required");

    *guard(&s.picks.0) = Some(keyfile);
    let name = s.svc.pick_merge_keyfile().unwrap();
    assert_eq!(name.as_deref(), Some("usb.key"));
    open().unwrap();
    s.svc.close_merge();
    assert!(guard(&s.svc.pending_keyfile).is_some());
    let session = s.svc.current_session().unwrap();
    assert!(guard(&session.merge).keyfile.is_none());
}

#[test]
fn locking_lets_go_of_the_other_copy() {
    let s = Setup::new();
    let path = s.conflict_copy();
    s.svc.open_merge(&path, None).unwrap();
    let session = s.svc.current_session().unwrap();
    assert!(guard(&session.merge).open.is_some());
    s.svc.lock();
    assert!(guard(&session.merge).open.is_none());
    assert_eq!(s.svc.merge_copies().unwrap_err().code, "vault-locked");
}
