//! Changing a vault that the other app has.

use super::*;
use crate::remote::upload::Patience;
use crate::{EventSink, Progress};
use pyxis_core::container::{ContainerChanges, SyncState};
use pyxis_core::vault::Layout;
use std::collections::BTreeSet;

/// An unlocked vault with these files, in an app that lets Pyxis change it.
fn writable(files: &[(&str, &[u8])]) -> World {
    let world = World::with(files);
    set(&world.app.takes_files);
    set(&world.app.may_change);
    world.phone.pick_remote_vault().unwrap().unwrap();
    world.phone.unlock(password()).unwrap();
    assert!(!world.phone.vault_info().unwrap().read_only);
    world
}

fn set(flag: &AtomicBool) {
    flag.store(true, Ordering::SeqCst);
}

fn clear(flag: &AtomicBool) {
    flag.store(false, Ordering::SeqCst);
}

/// What a computer finds on the server: the names, and what is not right.
fn on_the_server(world: &World) -> (Vec<String>, SyncState) {
    let mut found = None;
    world.on_the_computer(|session| {
        let list = session.container_list().unwrap();
        for entry in &list {
            session.check_saved(&entry.id).unwrap();
        }
        let mut names: Vec<_> = list.into_iter().map(|entry| entry.name).collect();
        names.sort();
        let sync = session.with_container_res(|c| c.sync_state()).unwrap();
        found = Some((names, sync.unwrap()));
    });
    found.unwrap()
}

fn files_there(world: &World) -> BTreeSet<PathBuf> {
    let mut files = Vec::new();
    all_files(&world.app.server, &mut files);
    files.retain(|file| !file.ends_with(LOCK_FILE));
    files.into_iter().collect()
}

/// Until what is not needed any more was deleted, which nobody waits for.
fn waits_for(what: impl Fn() -> bool) {
    let started = Instant::now();
    while !what() {
        assert!(started.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn try_add(world: &World, name: &str, data: &[u8]) -> Result<vault::EntryId, AppError> {
    let mut reader = data;
    (world.session()).container_add_from_reader(name, data.len() as u64, &mut reader)
}

#[test]
fn what_the_phone_changes_is_on_the_server_and_not_on_the_phone() {
    let mut world = writable(&[("a.txt", b"a"), ("old.txt", b"old"), ("b.txt", b"b")]);
    let can = world.phone.vault_info().unwrap().features;
    assert!(can.import && can.delete && can.rename && can.tags && can.folders && !can.rekey);
    let large = noise(700_000);
    let session = world.session();
    try_add(&world, "Trip/large.bin", &large).unwrap();
    session.container_mkdir("Empty").unwrap();
    session
        .container_delete(&id_of(&session, "old.txt"))
        .unwrap();
    let id = id_of(&session, "b.txt");
    session.container_replace_content(&id, b"new").unwrap();
    session.change_tags(|tags| tags.add(&[id], "tag")).unwrap();
    let renames = vec![(id_of(&session, "a.txt"), "renamed.txt".to_owned())];
    session
        .container_apply(ContainerChanges {
            renames,
            ..ContainerChanges::default()
        })
        .unwrap();

    // It is all here to be read, without the server.
    world.go_offline(true);
    assert!(*read(&world, "Trip/large.bin").unwrap() == large);
    world.go_offline(false);
    world.phone.clear_remote_cache().unwrap();
    assert!(*read(&world, "Trip/large.bin").unwrap() == large);
    assert_eq!(*read(&world, "b.txt").unwrap(), b"new");

    let all = ["Empty", "Trip/large.bin", "b.txt", "renamed.txt"];
    let (names, sync) = on_the_server(&world);
    assert_eq!(names, all);
    assert_eq!(sync, SyncState::default());
    world.on_the_computer(|session| {
        assert!(
            *session
                .container_read(&id_of(session, "Trip/large.bin"))
                .unwrap()
                == large
        );
    });
    drop(session);
    world.restart();
    let path = world.phone.list_vaults().unwrap().vaults[0].id.clone();
    world.phone.open_known_vault(path).unwrap();
    world.phone.unlock(password()).unwrap();
    assert_eq!(*read(&world, "renamed.txt").unwrap(), b"a");
    let tags = world.phone.list_entries().unwrap().tags;
    assert_eq!(tags[0].name, "tag");
}

#[test]
fn it_is_only_viewed_if_the_app_or_the_user_does_not_allow_more() {
    for (takes_files, may_change) in [(true, false), (false, true), (false, false)] {
        let world = World::with(&[("a.txt", b"a")]);
        world.app.takes_files.store(takes_files, Ordering::SeqCst);
        world.app.may_change.store(may_change, Ordering::SeqCst);
        world.phone.pick_remote_vault().unwrap();
        world.phone.unlock(password()).unwrap();
        assert!(world.phone.vault_info().unwrap().read_only);
        let details = world.phone.remote_details().unwrap().unwrap();
        assert_eq!(details.needs_permission, takes_files && !may_change);
        assert_eq!(code(try_add(&world, "c.txt", b"c")), "view-only");

        // Choosing it again is enough, once it is allowed.
        world.phone.lock();
        set(&world.app.takes_files);
        set(&world.app.may_change);
        world.phone.pick_remote_vault().unwrap();
        world.phone.unlock(password()).unwrap();
        try_add(&world, "c.txt", b"c").unwrap();
        assert_eq!(world.mirrors(), 1);
    }
}

#[test]
fn what_needs_all_of_the_vault_or_a_new_header_is_for_a_computer() {
    let world = writable(&[("a.txt", b"a"), ("b.txt", b"a")]);
    let before = files_there(&world);
    let header = fs::read(world.app.server.join(HEADER_FILE)).unwrap();
    let phone = &world.phone;
    let session = world.session();
    let new = || Zeroizing::new("another-password".to_owned());
    let dest = world.tmp.path().join("copy").display().to_string();
    let single = Layout::SingleFile;
    for (what, refused) in [
        (
            "password",
            code(phone.change_password(password(), new(), None)),
        ),
        (
            "recovery key",
            code(phone.generate_recovery_key(password())),
        ),
        (
            "no recovery key",
            code(phone.remove_recovery_key(password())),
        ),
        (
            "keyfile",
            code(phone.update_vault_keyfile(password(), false)),
        ),
        ("clean up", code(phone.clean_up(true))),
        ("clean up plan", code(phone.cleanup_details())),
        (
            "check",
            code(session.container_check(&mut |_, _| {}, &|| false)),
        ),
        (
            "recover",
            code(phone.recover_container(dest.clone(), new(), false)),
        ),
        (
            "convert",
            code(phone.convert_vault(dest.clone(), password(), single, false)),
        ),
        ("duplicates", code(phone.find_duplicates())),
    ] {
        assert_eq!(refused, "not-on-this-device", "{what}");
    }
    assert_eq!(code(phone.rekey_vault(password())), "invalid-input");
    assert!(!Path::new(&dest).exists());
    assert_eq!(files_there(&world), before);
    assert!(fs::read(world.app.server.join(HEADER_FILE)).unwrap() == header);
}

#[test]
fn a_file_that_could_not_be_written_is_written_again() {
    type Fault = fn(&copy::Writes) -> &Mutex<usize>;
    let faults: [Fault; 4] = [
        |w| &w.failures,
        |w| &w.lost_answers,
        |w| &w.gaps,
        |w| &w.late,
    ];
    for fault in faults {
        let world = writable(&[("a.txt", b"a")]);
        // The rest of a file that is late comes, however slow the machine is.
        guard(&world.phone.remote.patience).as_mut().unwrap().settle = Duration::from_secs(3);
        *guard(fault(&world.app.writes)) = 2;
        try_add(&world, "b.txt", b"b").unwrap();
        try_add(&world, "c.txt", b"c").unwrap();
        assert_eq!(*guard(fault(&world.app.writes)), 0);
        let (names, sync) = on_the_server(&world);
        assert_eq!(names, ["a.txt", "b.txt", "c.txt"]);
        assert_eq!(sync, SyncState::default());
        let made = files_there(&world);
        assert!(
            !made
                .iter()
                .any(|file| file.to_string_lossy().contains("(1)"))
        );
    }
}

#[test]
fn a_save_that_does_not_work_leaves_the_vault_as_it_was() {
    type Fault = fn(&OtherApp);
    let faults: &[(&str, Fault)] = &[
        ("unreachable", |app| *guard(&app.writes.failures) = 1000),
        ("unreachable", |app| *guard(&app.writes.gaps) = 1000),
        #[cfg(target_os = "linux")]
        ("disk-full", |app| set(&app.writes.is_full)),
        ("permission-denied", |app| set(&app.writes.renames)),
    ];
    let world = writable(&[("a.txt", b"a")]);
    for (want, fault) in faults {
        let before = files_there(&world);
        fault(&world.app);
        let e = try_add(&world, "b.txt", &noise(300_000)).unwrap_err();
        assert_eq!(e.code, *want, "{e:?}");
        assert!(e.message.contains("could not be saved"), "{e:?}");
        assert_eq!(names(&world), ["a.txt"]);
        *guard(&world.app.writes.failures) = 0;
        *guard(&world.app.writes.gaps) = 0;
        clear(&world.app.writes.is_full);
        clear(&world.app.writes.renames);
        waits_for(|| files_there(&world) == before);
        assert_eq!(on_the_server(&world).0, ["a.txt"]);
    }

    // The same without any connection. Afterwards it goes on.
    world.go_offline(true);
    assert_eq!(code(try_add(&world, "b.txt", b"b")), "unreachable");
    world.go_offline(false);
    try_add(&world, "b.txt", b"b").unwrap();
    assert_eq!(on_the_server(&world).0, ["a.txt", "b.txt"]);
}

#[test]
fn it_says_when_nobody_knows_whether_it_is_saved() {
    let world = writable(&[("a.txt", b"a")]);
    // The last file is written, and then the connection breaks.
    set(&world.app.writes.breaks_after_root);
    let e = try_add(&world, "b.txt", b"b").unwrap_err();
    assert_eq!(e.code, "unreachable");
    assert!(e.message.contains("may be saved or not"), "{e:?}");
    assert_eq!(names(&world), ["a.txt"]);
    clear(&world.app.writes.breaks_after_root);
    world.go_offline(false);

    // What is there can be read, and what is saved next loses nothing.
    let (names_there, sync) = on_the_server(&world);
    assert_eq!(names_there, ["a.txt", "b.txt"]);
    assert_eq!(sync, SyncState::default());
    try_add(&world, "c.txt", b"c").unwrap();
    world.phone.refresh_remote().unwrap();
    assert_eq!(names(&world), ["a.txt", "b.txt", "c.txt"]);
}

#[test]
fn a_phone_and_a_computer_change_it_at_the_same_time() {
    let world = writable(&[("a.txt", b"a"), ("both.txt", b"old")]);
    let replace = |session: &Session, data: &[u8]| {
        let id = id_of(session, "both.txt");
        session.container_replace_content(&id, data).unwrap();
    };
    world.on_the_computer(|session| {
        add(session, "computer.txt", b"1");
        replace(session, b"computer");
    });
    try_add(&world, "phone.txt", b"2").unwrap();
    replace(&world.session(), b"phone");
    assert_eq!(on_the_server(&world).1.others, 1);

    // The phone merges both when it looks what is new.
    world.phone.refresh_remote().unwrap();
    let status = world.phone.sync_status().unwrap().unwrap();
    assert_eq!(
        (status.others, status.unread, status.missing.len()),
        (0, 0, 0)
    );
    assert_eq!(status.both_kept.len(), 2, "{status:?}");
    assert_eq!(names(&world).len(), 5);
    let (names_there, sync) = on_the_server(&world);
    assert_eq!(sync, SyncState::default());
    let mut names_here = names(&world);
    names_here.sort();
    assert_eq!(names_there, names_here);

    // Or when it is unlocked.
    world.on_the_computer(|session| add(session, "later.txt", b"3"));
    try_add(&world, "too.txt", b"4").unwrap();
    world.phone.lock();
    let path = world.phone.list_vaults().unwrap().vaults[0].id.clone();
    world.phone.open_known_vault(path).unwrap();
    world.phone.unlock(password()).unwrap();
    assert_eq!(names(&world).len(), 7);
    assert_eq!(on_the_server(&world).1.others, 0);
}

#[test]
fn nothing_is_saved_in_another_vault() {
    let world = writable(&[("a.txt", b"a")]);
    // With another password, it is the same one.
    let changes_password = |from: &'static [u8], to: &'static [u8]| {
        let (lock, header) = store::open_exclusive(&world.app.server).unwrap();
        let key = vault::unlock(&header, from).unwrap();
        let c = Container::open(&world.app.server, key, &lock).unwrap();
        c.change_password(&lock, from, to, None).unwrap();
    };
    changes_password(PASSWORD.as_bytes(), b"another-password");
    try_add(&world, "b.txt", b"b").unwrap();
    changes_password(b"another-password", PASSWORD.as_bytes());
    assert_eq!(on_the_server(&world).0, ["a.txt", "b.txt"]);

    let other = World::with(&[("a.txt", b"other")]);
    let header = fs::read(other.app.server.join(HEADER_FILE)).unwrap();
    fs::write(world.app.server.join(HEADER_FILE), header).unwrap();
    let before = files_there(&world);
    assert_eq!(code(try_add(&world, "c.txt", b"c")), "vault-changed");
    waits_for(|| files_there(&world) == before);
    fs::remove_file(world.app.server.join(HEADER_FILE)).unwrap();
    assert_eq!(code(try_add(&world, "c.txt", b"c")), "vault-changed");
}

#[test]
fn a_save_stops_when_the_vault_is_locked_or_the_user_wants() {
    let soon = Duration::from_secs(10);
    for locks in [true, false] {
        let world = writable(&[("a.txt", b"a")]);
        let made = guard(&world.app.writes.made).len();
        *guard(&world.app.writes.hangs_after) = Some(made + 1);
        std::thread::scope(|scope| {
            let adds = scope.spawn(|| {
                let _operation = world.phone.begin_operation().unwrap();
                try_add(&world, "b.bin", &noise(300_000))
            });
            waits_for(|| world.app.hangs.load(Ordering::SeqCst));
            let started = Instant::now();
            if locks {
                world.phone.interrupt_remote();
                world.phone.lock();
            } else {
                world.phone.cancel_operation();
            }
            assert_eq!(code(adds.join().unwrap()), "cancelled");
            assert!(started.elapsed() < soon);
        });
        clear(&world.app.hangs);
        *guard(&world.app.writes.hangs_after) = None;
        assert_eq!(on_the_server(&world).0, ["a.txt"]);
        if !locks {
            try_add(&world, "c.txt", b"c").unwrap();
            assert_eq!(on_the_server(&world).0, ["a.txt", "c.txt"]);
        }
    }
}

#[test]
fn it_ends_when_the_other_app_never_answers() {
    let world = World::with(&[("a.txt", b"a")]);
    set(&world.app.takes_files);
    set(&world.app.may_change);
    let short = Duration::from_millis(700);
    *guard(&world.phone.remote.patience) = Some(Patience {
        stuck: short,
        stop: short,
        ..copy::PATIENCE
    });
    world.phone.pick_remote_vault().unwrap();
    world.phone.unlock(password()).unwrap();
    // First with a pack, then with the root.
    for (files, name) in [(1, "b.txt"), (2, "c.txt")] {
        let made = guard(&world.app.writes.made).len();
        *guard(&world.app.writes.hangs_after) = Some(made + files);
        assert_eq!(code(try_add(&world, name, b"b")), "unreachable");
        clear(&world.app.hangs);
        *guard(&world.app.writes.hangs_after) = None;
    }
    try_add(&world, "d.txt", b"d").unwrap();
    // The threads that were given up delete the files that they had made, which
    // are still empty, and nobody waits for that.
    let is_empty = |file: &PathBuf| fs::metadata(file).is_ok_and(|file| file.len() == 0);
    waits_for(|| !files_there(&world).iter().any(is_empty));
    let (names, sync) = on_the_server(&world);
    assert!(names.contains(&"d.txt".to_owned()) && !names.contains(&"b.txt".to_owned()));
    assert_eq!((sync.unread, sync.missing.len()), (0, 0));
}

#[test]
fn only_what_was_added_here_gets_a_preview_that_is_saved() {
    let mut picture = Vec::new();
    image::RgbImage::from_fn(40, 40, |x, y| image::Rgb([x as u8, y as u8, 0]))
        .write_to(
            &mut std::io::Cursor::new(&mut picture),
            image::ImageFormat::Png,
        )
        .unwrap();
    let mut large = picture.clone();
    large.resize(MAX_PREVIEW_SOURCE as usize + 1, 0);
    let world = writable(&[("old.png", &picture), ("old large.png", &large)]);
    let session = world.session();
    let get = |name: &str| {
        let id = store::to_hex(&id_of(&session, name));
        media::serve(Some(&session), &format!("/thumb/{id}")).status
    };
    assert_eq!(get("old.png"), 200);
    assert_eq!(get("old large.png"), 404);
    assert!(!session.has_pending_image_thumbs());

    try_add(&world, "new.png", &large).unwrap();
    assert_eq!(get("new.png"), 200);
    assert!(session.has_pending_image_thumbs());
    session.persist_queued_image_thumbs();
    world.on_the_computer(|session| {
        let id = id_of(session, "new.png");
        assert!(session.container_thumbnail(&id).unwrap().is_some());
    });
}

/// What the progress bar shows.
#[derive(Default)]
struct Bar(Mutex<Vec<Progress>>);

impl EventSink for Bar {
    fn progress(&self, progress: Progress) {
        guard(&self.0).push(progress);
    }
}

#[test]
fn a_save_that_takes_long_shows_that() {
    let world = World::with(&[("a.txt", b"a")]);
    set(&world.app.takes_files);
    set(&world.app.may_change);
    let bar = Arc::new(Bar::default());
    let mut providers = world.phone.providers.clone();
    providers.events = bar.clone();
    let phone = AppService::new_with_pyxis_os(providers, false, None);
    phone.load_settings();
    phone.pick_remote_vault().unwrap();
    phone.unlock(password()).unwrap();
    let session = phone.current_session().unwrap();
    guard(&bar.0).clear();
    session.container_mkdir("Quick").unwrap();

    set(&world.app.hangs);
    std::thread::scope(|scope| {
        let saves = scope.spawn(|| session.container_mkdir("Slow"));
        waits_for(|| !guard(&bar.0).is_empty());
        clear(&world.app.hangs);
        saves.join().unwrap().unwrap();
    });
    let shown = guard(&bar.0);
    let (last, first) = (shown.last().unwrap(), &shown[0]);
    assert!(first.label.contains("server") && !first.cancellable);
    assert!(last.label.is_empty());
}

#[test]
fn a_tv_never_changes_it() {
    let world = World::with(&[("a.txt", b"a")]);
    set(&world.app.takes_files);
    set(&world.app.may_change);
    let tv = AppService::new_restricted(world.phone.providers.clone(), false, true);
    tv.load_settings();
    tv.pick_remote_vault().unwrap();
    tv.unlock(password()).unwrap();
    let session = tv.current_session().unwrap();
    assert!(session.is_view_only_remote());
    assert_eq!(code(session.container_mkdir("New")), "view-only");
    assert!(guard(&world.app.writes.made).is_empty());
}
