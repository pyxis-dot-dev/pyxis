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

#[test]
fn moves_the_encrypted_files_and_deletes_the_old_ones() {
    let tmp = tempfile::tempdir().unwrap();
    let src = vault_in(tmp.path(), "Trip");
    let before = bytes_of(&src);
    let target = tmp.path().join("sd");
    fs::create_dir(&target).unwrap();
    let mut last = (0, 0);
    let moved = move_vault(&src, &target, &no_limit, &mut |d, t| last = (d, t)).unwrap();
    assert_eq!(moved.dest, target.join("Trip"));
    assert!(!moved.old_left);
    assert_eq!(bytes_of(&moved.dest), before, "identical encrypted files");
    assert!(last.0 == last.1 && last.1 > 0, "progress reached the total");
    assert!(!src.exists(), "old folder gone");
    assert!(!target.join(format!("{MOVE_TEMP_PREFIX}Trip")).exists());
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
    let left = target.join(format!("{MOVE_TEMP_PREFIX}Trip"));
    fs::create_dir_all(left.join(PACKS_DIR)).unwrap();
    fs::write(left.join(PACKS_DIR).join("00.pxp.pxtmp"), b"half").unwrap();

    let before = pack_files(&src).unwrap();
    let moved = move_vault(&src, &target, &no_limit, &mut |_, _| {}).unwrap();
    assert!(!moved.old_left && !src.exists() && !left.exists());
    assert_eq!(pack_files(&moved.dest).unwrap(), before);
    let (lock, _header) = store::open_exclusive(&moved.dest).unwrap();
    let c = Container::open(&moved.dest, key, &lock).unwrap();
    assert!(c.sync_state().unwrap().unwrap().is_complete());
    assert_eq!(*c.read(&c.list()[0].id).unwrap(), b"text");

    // Only files that a move makes are cleared away.
    fs::create_dir_all(left.join(ROOTS_DIR)).unwrap();
    fs::write(left.join(ROOTS_DIR).join("photo.jpg"), b"mine").unwrap();
    assert!(remove_leftover(&left).is_err());
    assert!(left.join(ROOTS_DIR).join("photo.jpg").exists());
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
    assert!(!room.join("Trip").exists() && !room.join(format!("{MOVE_TEMP_PREFIX}Trip")).exists());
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
fn a_leftover_temp_folder_is_cleared_only_if_it_is_ours() {
    let tmp = tempfile::tempdir().unwrap();
    let src = vault_in(tmp.path(), "Trip");
    let target = tmp.path().join("t");
    let temp = target.join(format!("{MOVE_TEMP_PREFIX}Trip"));
    fs::create_dir_all(&temp).unwrap();
    fs::write(temp.join("vault.pxc.pxtmp"), b"half").unwrap();
    fs::write(temp.join("notes.txt"), b"mine").unwrap();
    assert!(move_vault(&src, &target, &no_limit, &mut |_, _| {}).is_err());
    assert!(temp.join("notes.txt").exists(), "foreign file kept");
    fs::remove_file(temp.join("notes.txt")).unwrap();
    let moved = move_vault(&src, &target, &no_limit, &mut |_, _| {}).unwrap();
    assert!(moved.dest.join(HEADER_FILE).is_file() && !temp.exists());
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
