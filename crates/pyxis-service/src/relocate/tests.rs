use super::*;
use pyxis_core::container::Container;
use pyxis_core::vault::Algorithm;

/// A real (tiny) vault at `<tmp>/<name>`; returns its folder.
fn vault_in(parent: &Path, name: &str) -> PathBuf {
    let dir = parent.join(name);
    fs::create_dir_all(&dir).unwrap();
    let made =
        Container::create_for_tests(&dir, b"testpass1", Algorithm::DEFAULT, 1024, 8).unwrap();
    drop(made);
    fs::write(dir.join(QUICK_FILE), b"quick blob").unwrap();
    dir
}

fn no_limit(_: &Path) -> Option<u64> {
    None
}

fn bytes_of(dir: &Path) -> Vec<(String, Vec<u8>)> {
    VAULT_FILES
        .iter()
        .filter(|f| dir.join(f).is_file())
        .map(|f| (f.to_string(), fs::read(dir.join(f)).unwrap()))
        .collect()
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = (fs::read_dir(dir).unwrap())
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn moves_the_encrypted_files_and_deletes_the_old_ones() {
    let tmp = tempfile::tempdir().unwrap();
    let src = vault_in(tmp.path(), "Trip");
    let before = bytes_of(&src);
    let target = tmp.path().join("sd");
    fs::create_dir(&target).unwrap();
    let mut last = (0, 0);
    let moved = move_vault(&src, &target, &no_limit, &mut |d, t| {
        last = (d, t);
        // Copied to where it is to be, and no vault until all is there.
        assert_eq!(names_in(&target), ["Trip"]);
        assert!(is_leftover(&target.join("Trip")));
    })
    .unwrap();
    assert_eq!(moved.dest, target.join("Trip"));
    assert!(!moved.old_left);
    assert_eq!(bytes_of(&moved.dest), before, "identical encrypted files");
    assert!(last.0 == last.1 && last.1 > 0, "progress reached the total");
    assert!(!src.exists(), "old folder gone");
    assert_eq!(
        names_in(&moved.dest),
        [QUICK_FILE, CONTAINER_FILE, HEADER_FILE]
    );
    // Still opens as a vault.
    let (_lock, header) = store::open_exclusive(&moved.dest).unwrap();
    assert!(pyxis_core::vault::unlock(&header, b"testpass1").is_ok());
}

#[test]
fn moves_the_packs_and_roots_of_a_synced_vault() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("Trip");
    fs::create_dir(&src).unwrap();
    let (alg, password) = (Algorithm::DEFAULT, b"testpass1");
    let (_h, key, lock, mut c) =
        Container::create_packs_for_tests(&src, password, alg, 1024, true).unwrap();
    c.add(&lock, "note.txt", b"text").unwrap();
    drop((lock, c));
    let target = tmp.path().join("sd");
    fs::create_dir(&target).unwrap();
    // What is left of a move that was interrupted.
    let left = target.join("Trip");
    fs::create_dir_all(left.join(PACKS_DIR)).unwrap();
    fs::write(left.join(PACKS_DIR).join("00.pxp"), b"half").unwrap();
    fs::write(left.join(MOVING_FILE), b"").unwrap();

    let before = pack_files(&src).unwrap();
    let moved = move_vault(&src, &target, &no_limit, &mut |_, _| {}).unwrap();
    assert!(!moved.old_left && !src.exists() && !is_leftover(&left));
    assert_eq!(pack_files(&moved.dest).unwrap(), before);
    let (lock, _header) = store::open_exclusive(&moved.dest).unwrap();
    let c = Container::open(&moved.dest, key, &lock).unwrap();
    assert!(c.sync_state().unwrap().unwrap().is_complete());
    assert_eq!(*c.read(&c.list()[0].id).unwrap(), b"text");
}

#[test]
fn refuses_bad_destinations_and_leaves_the_original_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let src = vault_in(tmp.path(), "Trip");
    let before = bytes_of(&src);
    // Into itself, where it already is, onto an existing folder.
    let inner = src.join("inner");
    fs::create_dir(&inner).unwrap();
    assert!(move_vault(&src, &inner, &no_limit, &mut |_, _| {}).is_err());
    fs::remove_dir(&inner).unwrap();
    assert!(move_vault(&src, tmp.path(), &no_limit, &mut |_, _| {}).is_err());
    let taken = tmp.path().join("taken");
    fs::create_dir_all(taken.join("Trip")).unwrap();
    let e = move_vault(&src, &taken, &no_limit, &mut |_, _| {}).unwrap_err();
    assert_eq!(e.code, "already-exists");
    // Not enough room.
    let room = tmp.path().join("small");
    fs::create_dir(&room).unwrap();
    let e = move_vault(&src, &room, &|_| Some(1000), &mut |_, _| {}).unwrap_err();
    assert_eq!(e.code, "disk-full");
    assert!(!room.join("Trip").exists());
    // A failure mid-copy (here: the destination vanishes) removes the partial copy.
    let gone = tmp.path().join("gone");
    fs::create_dir(&gone).unwrap();
    let e = move_vault(
        &src,
        &gone,
        &|p: &Path| {
            let _ = fs::remove_dir(p);
            None
        },
        &mut |_, _| {},
    );
    assert!(e.is_err());
    assert_eq!(bytes_of(&src), before, "original untouched");
    // Not a vault.
    let empty = tmp.path().join("empty");
    fs::create_dir(&empty).unwrap();
    assert!(move_vault(&empty, &taken, &no_limit, &mut |_, _| {}).is_err());
}

#[test]
fn a_version_that_arrives_during_the_move_is_not_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    let src = vault_in(tmp.path(), "Trip");
    let target = tmp.path().join("t");
    fs::create_dir(&target).unwrap();
    let file = src.join(CONTAINER_FILE);
    let mut newer = fs::read(&file).unwrap();
    newer[0] ^= 1;
    fs::write(src.join("arriving"), &newer).unwrap();
    // vault.pxc is copied first; it is replaced while the rest is.
    let e = move_vault(&src, &target, &no_limit, &mut |done, total| {
        if done == total {
            fs::rename(src.join("arriving"), &file).unwrap();
        }
    })
    .unwrap_err();
    assert_eq!(e.code, "vault-changed");
    assert_eq!(fs::read(&file).unwrap(), newer);
    assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
}

#[test]
fn an_interrupted_copy_is_cleared_only_if_it_is_surely_one() {
    let tmp = tempfile::tempdir().unwrap();
    let src = vault_in(tmp.path(), "Trip");
    let target = tmp.path().join("t");
    let left = target.join("Trip");
    let refused = |why: &str| {
        let before = names_in(&left);
        let e = move_vault(&src, &target, &no_limit, &mut |_, _| {}).unwrap_err();
        assert_eq!(e.code, "already-exists", "{why}");
        assert_eq!(names_in(&left), before, "{why}");
        assert!(src.join(HEADER_FILE).is_file(), "{why}");
    };
    fs::create_dir_all(left.join(ROOTS_DIR)).unwrap();
    fs::write(left.join(CONTAINER_FILE), b"half").unwrap();
    refused("a sync app may be bringing this vault");

    fs::write(left.join(MOVING_FILE), b"").unwrap();
    fs::write(left.join(HEADER_FILE), b"header").unwrap();
    refused("a complete copy, which may have been used");
    fs::remove_file(left.join(HEADER_FILE)).unwrap();

    let photo = left.join(ROOTS_DIR).join("photo.jpg");
    fs::write(&photo, b"mine").unwrap();
    refused("a file of the user");
    assert!(photo.exists());
    fs::remove_file(photo).unwrap();

    fs::write(left.join("vault.pxh.0123.pxtmp"), b"half").unwrap();
    let moved = move_vault(&src, &target, &no_limit, &mut |_, _| {}).unwrap();
    assert_eq!(moved.dest, left);
    assert!(!src.exists());
    assert_eq!(names_in(&left), [QUICK_FILE, CONTAINER_FILE, HEADER_FILE]);
}

#[test]
fn picked_trees_become_real_paths_only_on_device_storage() {
    let primary = Path::new("/storage/emulated/0");
    let tree = "content://com.android.externalstorage.documents/tree/x";
    assert_eq!(
        tree_path(tree, "primary:Documents/Pyxis", primary).unwrap(),
        PathBuf::from("/storage/emulated/0/Documents/Pyxis")
    );
    assert_eq!(tree_path(tree, "primary:", primary).unwrap(), primary);
    assert_eq!(
        tree_path(tree, "home:Vaults", primary).unwrap(),
        PathBuf::from("/storage/emulated/0/Documents/Vaults")
    );
    assert_eq!(
        tree_path(tree, "1A2B-3C4D:Vaults", primary).unwrap(),
        PathBuf::from("/storage/1A2B-3C4D/Vaults")
    );
    for (uri, id) in [
        (tree, "primary:a/../../x"),
        (tree, "raw:/data/x"),
        (tree, "nocolon"),
        (
            "content://com.android.providers.downloads.documents/tree/1",
            "primary:x",
        ),
        (
            "content://com.google.android.apps.docs.storage/tree/a",
            "primary:x",
        ),
    ] {
        assert!(tree_path(uri, id, primary).is_err(), "{uri} {id}");
    }
}

#[test]
fn places_are_short() {
    assert_eq!(
        short_place(Path::new("/storage/emulated/0/Documents/Pyxis/Trip")),
        "Documents/Pyxis"
    );
    assert_eq!(short_place(Path::new("/storage/emulated/0/Trip")), "Phone");
    assert_eq!(
        short_place(Path::new("/storage/1A2B-3C4D/Vaults/Trip")),
        "SD card/Vaults"
    );
    assert_eq!(short_place(Path::new("/storage/1A2B-3C4D/Trip")), "SD card");
    assert_eq!(
        short_place(Path::new("/home/u/Vaults/Trip")),
        "/home/u/Vaults"
    );
}

#[test]
fn deleting_a_vault_deletes_its_own_files_only() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = vault_in(tmp.path(), "Trip");
    for name in [PACKS_DIR, ROOTS_DIR] {
        fs::create_dir(dir.join(name)).unwrap();
    }
    let ours = [
        "vault.pxh.pxtmp",
        "vault.pxh.0123456789abcdef.pxtmp",
        PENDING_HEADER,
        PENDING_CONTAINER,
        OLD_HEADER,
        OLD_CONTAINER,
        COMMIT_MARKER,
        LOCK_FILE,
        "packs/00ff.pxp",
        "packs/00ff.pxp.0123456789abcdef.pxtmp",
        "roots/00ff.pxr",
    ];
    for name in ours {
        fs::write(dir.join(name), b"x").unwrap();
    }
    let others = ["packs/holiday.jpg", "vault (copy).pxh", "vault.pxc.bak"];
    for name in others {
        fs::write(dir.join(name), b"x").unwrap();
    }
    assert!(!delete_vault(&dir).unwrap(), "the folder has other files");
    assert_eq!(
        names_in(&dir),
        [PACKS_DIR, "vault (copy).pxh", "vault.pxc.bak"]
    );
    assert_eq!(names_in(&dir.join(PACKS_DIR)), ["holiday.jpg"]);

    let dir = vault_in(tmp.path(), "Other");
    assert!(delete_vault(&dir).unwrap());
    assert!(!dir.exists());
}

#[cfg(unix)]
#[test]
fn deleting_a_vault_follows_no_links() {
    let tmp = tempfile::tempdir().unwrap();
    let elsewhere = tmp.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    fs::write(elsewhere.join("00ff.pxp"), b"x").unwrap();
    let dir = vault_in(tmp.path(), "Trip");
    std::os::unix::fs::symlink(&elsewhere, dir.join(PACKS_DIR)).unwrap();
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    assert!(delete_vault(&link).is_err());
    assert!(dir.join(HEADER_FILE).is_file());
    assert!(!delete_vault(&dir).unwrap());
    assert!(elsewhere.join("00ff.pxp").is_file());
}

#[test]
fn repair_data_moves_with_the_vault() {
    let tmp = tempfile::tempdir().unwrap();
    let src = vault_in(tmp.path(), "Trip");
    fs::write(src.join(REPAIR_FILE), b"repair data").unwrap();
    let target = tmp.path().join("target");
    fs::create_dir(&target).unwrap();
    let moved = move_vault(&src, &target, &no_limit, &mut |_, _| {}).unwrap();
    let copy = fs::read(moved.dest.join(REPAIR_FILE)).unwrap();
    assert_eq!(copy, b"repair data");
    assert!(!src.exists());
}
