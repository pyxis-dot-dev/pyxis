//! Tests for the best-effort wipe and the import verification.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Scratch {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pyxis-wipe-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        // Put write permission back so the cleanup can't fail.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn quiet() -> impl FnMut(u64) {
    |_| {}
}

const SECRET: &[u8] = b"TOP SECRET original contents that must be gone";

#[test]
fn a_file_is_overwritten_before_it_is_deleted() {
    // A second hard link lets us look at the data after the first name is
    // gone (the app never allows this; the test opts in).
    let s = Scratch::new();
    let original = s.path("secret.txt");
    let data: Vec<u8> = SECRET.repeat(350); // ~16 KiB
    fs::write(&original, &data).unwrap();
    let witness = s.path("witness");
    fs::hard_link(&original, &witness).unwrap();
    let mut done = 0u64;
    let outcome = wipe_file(
        &original,
        &WipeOptions {
            expected: None,
            allow_hard_links: true,
            expected_hash: None,
        },
        &mut |n| done = n,
    );
    // Unix counts the other name and adds a note. Windows doesn't count
    // hard links (no stable std API, see `link_count`), so no note there.
    #[cfg(unix)]
    assert!(
        matches!(outcome, WipeOutcome::WipedBestEffort(_)),
        "{outcome:?}"
    );
    #[cfg(not(unix))]
    assert!(
        matches!(
            outcome,
            WipeOutcome::Wiped | WipeOutcome::WipedBestEffort(_)
        ),
        "{outcome:?}"
    );
    assert!(!original.exists(), "the name is gone");
    assert_eq!(done, data.len() as u64, "every byte was overwritten");
    // Through the other name: truncated to 0, so nothing of it is left.
    assert_eq!(fs::read(&witness).unwrap(), b"");
    // Only the witness is left: the random temporary name is gone too.
    assert_eq!(s.names(), ["witness"]);
}

#[test]
fn the_overwrite_is_random_and_covers_everything_before_truncation() {
    // Watch the data at the moment of truncation, through a hard link, by
    // stopping in the progress callback after the last piece.
    let s = Scratch::new();
    let original = s.path("a.bin");
    let data = vec![0xAAu8; 1024 * 1024 + 17]; // > WIPE_CHUNK (1 MiB) so multiple pieces run
    fs::write(&original, &data).unwrap();
    let witness = s.path("w");
    fs::hard_link(&original, &witness).unwrap();
    let mut seen = None;
    let total = data.len() as u64;
    let mut done = 0;
    let witness2 = witness.clone();
    wipe_file(
        &original,
        &WipeOptions {
            expected: None,
            allow_hard_links: true,
            expected_hash: None,
        },
        &mut |n| {
            done = n;
            if done == total {
                seen = Some(fs::read(&witness2).unwrap());
            }
        },
    );
    let seen = seen.expect("saw the overwritten data");
    assert_eq!(seen.len(), data.len());
    assert!(
        !seen.windows(64).any(|w| w.iter().all(|&b| b == 0xAA)),
        "no original bytes left"
    );
    // Random, not a fixed pattern: lots of distinct byte values.
    let distinct: std::collections::HashSet<u8> = seen.iter().copied().collect();
    assert!(distinct.len() > 200);
}

#[test]
fn a_plain_file_is_wiped_completely() {
    let s = Scratch::new();
    let p = s.path("x.txt");
    fs::write(&p, SECRET).unwrap();
    assert_eq!(
        wipe_file(&p, &WipeOptions::default(), &mut quiet()),
        WipeOutcome::Wiped
    );
    assert!(s.names().is_empty(), "{:?}", s.names());
    // An empty file is fine too.
    fs::write(&p, b"").unwrap();
    assert_eq!(
        wipe_file(&p, &WipeOptions::default(), &mut quiet()),
        WipeOutcome::Wiped
    );
    assert_eq!(
        wipe_file(&p, &WipeOptions::default(), &mut quiet()),
        WipeOutcome::Failed(WipeFailure::NotFound)
    );
}

#[test]
fn hard_links_are_refused_by_default() {
    let s = Scratch::new();
    let p = s.path("x");
    fs::write(&p, SECRET).unwrap();
    fs::hard_link(&p, s.path("other-name")).unwrap();
    let outcome = wipe_file(&p, &WipeOptions::default(), &mut quiet());
    #[cfg(unix)]
    {
        assert_eq!(outcome, WipeOutcome::Failed(WipeFailure::HardLinked(2)));
        assert_eq!(fs::read(&p).unwrap(), SECRET, "untouched");
        assert!(outcome_text(&outcome).contains("1 other hard link"));
    }
    #[cfg(not(unix))]
    let _ = outcome;
}

#[cfg(unix)]
fn outcome_text(o: &WipeOutcome) -> String {
    match o {
        WipeOutcome::Failed(f) => f.to_string(),
        other => format!("{other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn symlinks_are_refused_and_their_target_is_untouched() {
    let s = Scratch::new();
    let target = s.path("target");
    fs::write(&target, SECRET).unwrap();
    let link = s.path("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(
        wipe_file(&link, &WipeOptions::default(), &mut quiet()),
        WipeOutcome::Failed(WipeFailure::Symlink)
    );
    assert_eq!(fs::read(&target).unwrap(), SECRET);
    assert!(fs::symlink_metadata(&link).is_ok(), "the link itself stays");
}

#[test]
fn folders_are_refused() {
    let s = Scratch::new();
    let d = s.path("dir");
    fs::create_dir(&d).unwrap();
    assert_eq!(
        wipe_file(&d, &WipeOptions::default(), &mut quiet()),
        WipeOutcome::Failed(WipeFailure::NotRegular)
    );
    assert!(d.is_dir());
}

#[test]
fn a_read_only_file_is_wiped() {
    let s = Scratch::new();
    let p = s.path("ro.txt");
    fs::write(&p, SECRET).unwrap();
    let mut perms = fs::metadata(&p).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&p, perms).unwrap();
    let outcome = wipe_file(&p, &WipeOptions::default(), &mut quiet());
    #[cfg(unix)]
    {
        assert_eq!(outcome, WipeOutcome::Wiped);
        assert!(s.names().is_empty());
    }
    // Windows (untested so far): clearing the read-only attribute through
    // a read-only handle may be refused. Either way the result must be
    // safe: wiped completely, or kept untouched with a reason.
    #[cfg(not(unix))]
    match outcome {
        WipeOutcome::Wiped => assert!(s.names().is_empty()),
        WipeOutcome::Failed(WipeFailure::PermissionDenied(_)) => {
            assert_eq!(fs::read(&p).unwrap(), SECRET, "untouched");
            let mut perms = fs::metadata(&p).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false); // so the scratch folder can be removed
            let _ = fs::set_permissions(&p, perms);
        }
        other => panic!("{other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn a_file_in_a_read_only_folder_is_kept_untouched() {
    // We can write the file but not delete it: the rename comes first, so
    // nothing is destroyed and the failure is reported.
    use std::os::unix::fs::PermissionsExt;
    let s = Scratch::new();
    let p = s.path("x");
    fs::write(&p, SECRET).unwrap();
    fs::set_permissions(&s.0, fs::Permissions::from_mode(0o555)).unwrap();
    let outcome = wipe_file(&p, &WipeOptions::default(), &mut quiet());
    fs::set_permissions(&s.0, fs::Permissions::from_mode(0o755)).unwrap();
    if is_root() {
        return; // root may write anywhere; nothing to test
    }
    assert!(
        matches!(
            outcome,
            WipeOutcome::Failed(WipeFailure::PermissionDenied(_))
        ),
        "{outcome:?}"
    );
    assert_eq!(fs::read(&p).unwrap(), SECRET, "untouched");
}

#[cfg(unix)]
fn is_root() -> bool {
    // Writing into a 0o555 folder only works for root.
    let probe = std::env::temp_dir().join(format!("pyxis-root-probe-{}", std::process::id()));
    let _ = fs::remove_dir_all(&probe);
    fs::create_dir(&probe).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o555)).unwrap();
    let root = fs::write(probe.join("x"), b"").is_ok();
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o755)).unwrap();
    let _ = fs::remove_dir_all(&probe);
    root
}

#[test]
fn a_changed_file_is_kept() {
    let s = Scratch::new();
    let p = s.path("x");
    fs::write(&p, SECRET).unwrap();
    let stamp = FileStamp::of(&fs::metadata(&p).unwrap());
    // Changed size.
    fs::write(&p, b"different and longer contents than before, really").unwrap();
    let opts = WipeOptions {
        expected: Some(stamp),
        allow_hard_links: false,
        expected_hash: None,
    };
    assert_eq!(
        wipe_file(&p, &opts, &mut quiet()),
        WipeOutcome::Failed(WipeFailure::Changed)
    );
    assert!(p.exists());
    // Replaced by another file (same size): another inode on Unix.
    fs::write(&p, SECRET).unwrap();
    let stamp = FileStamp::of(&fs::metadata(&p).unwrap());
    let other = s.path("other");
    fs::write(&other, SECRET).unwrap();
    fs::rename(&other, &p).unwrap();
    let opts = WipeOptions {
        expected: Some(stamp),
        allow_hard_links: false,
        expected_hash: None,
    };
    #[cfg(unix)]
    assert_eq!(
        wipe_file(&p, &opts, &mut quiet()),
        WipeOutcome::Failed(WipeFailure::Changed)
    );
    #[cfg(not(unix))]
    let _ = opts;
    assert_eq!(fs::read(&p).unwrap(), SECRET);
}

#[test]
fn the_random_name_is_new_each_time_and_hidden() {
    let a = random_sibling(Path::new("/x/photo.jpg"));
    let b = random_sibling(Path::new("/x/photo.jpg"));
    assert_ne!(a, b);
    assert_eq!(a.parent(), Some(Path::new("/x")));
    let name = a.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with(".pyxis-wipe-") && name.len() == ".pyxis-wipe-".len() + 32);
    assert!(!name.contains("photo"), "the old name is not kept");
}

#[test]
fn empty_folders_are_removed_up_to_the_root_but_never_above_or_non_empty() {
    let s = Scratch::new();
    let root = s.path("Trip");
    fs::create_dir_all(root.join("a/b")).unwrap();
    fs::create_dir_all(root.join("keep")).unwrap();
    fs::write(root.join("keep/other.txt"), b"not imported").unwrap();
    let f1 = root.join("a/b/1.jpg");
    let f2 = root.join("keep/2.jpg");
    // Pretend both were wiped (they never existed): their folders are tried.
    let removed = remove_empty_dirs(&root, &[f1, f2]);
    assert_eq!(removed, 2, "a/b and a");
    assert!(!root.join("a").exists());
    assert!(
        root.join("keep/other.txt").exists(),
        "non-empty folder kept"
    );
    assert!(root.exists(), "the root still holds keep/");
    assert!(s.0.exists(), "never above the root");
    // Now everything is gone: the root goes too, its parent never.
    fs::remove_file(root.join("keep/other.txt")).unwrap();
    assert_eq!(remove_empty_dirs(&root, &[root.join("keep/2.jpg")]), 2);
    assert!(!root.exists());
    assert!(s.0.exists());
    // A file outside the root is ignored completely.
    let outside = s.path("elsewhere");
    fs::create_dir(&outside).unwrap();
    assert_eq!(remove_empty_dirs(&root, &[outside.join("x")]), 0);
    assert!(outside.exists());
}

#[test]
fn the_warning_is_the_exact_agreed_text() {
    assert_eq!(
        LIMITS_WARNING,
        "On SSDs, journaling or copy-on-write filesystems (btrfs, ZFS, NTFS, ext4 journal), \
         snapshots, backups, cloud sync and trash folders can keep copies. For strong \
         protection use full-disk encryption."
    );
}

#[test]
fn the_content_check_keeps_a_file_whose_bytes_differ() {
    // Same size, same inode, even the same modification time: only the
    // bytes differ. Size + time + inode can't see this; the hash does.
    let s = Scratch::new();
    let p = s.path("x");
    fs::write(&p, b"0123456789").unwrap();
    let meta = fs::metadata(&p).unwrap();
    let stamp = FileStamp::of(&meta);
    let imported: [u8; 32] = Sha256::digest(b"0123456789").into();
    {
        let mut f = OpenOptions::new().write(true).open(&p).unwrap();
        f.write_all(b"9876543210").unwrap();
        // Put the old time back, like a sneaky program could.
        f.set_modified(meta.modified().unwrap()).unwrap();
    }
    let opts = WipeOptions {
        expected: Some(stamp),
        allow_hard_links: false,
        expected_hash: Some(imported),
    };
    assert_eq!(
        wipe_file(&p, &opts, &mut quiet()),
        WipeOutcome::Failed(WipeFailure::Changed)
    );
    assert_eq!(fs::read(&p).unwrap(), b"9876543210", "untouched");
    assert_eq!(s.names(), ["x"], "not even renamed");

    // The right hash: wiped, and progress runs from 0 to the size once.
    let current: [u8; 32] = Sha256::digest(b"9876543210").into();
    let stamp = FileStamp::of(&fs::metadata(&p).unwrap());
    let opts = WipeOptions {
        expected: Some(stamp),
        allow_hard_links: false,
        expected_hash: Some(current),
    };
    let mut seen = Vec::new();
    assert_eq!(
        wipe_file(&p, &opts, &mut |n| seen.push(n)),
        WipeOutcome::Wiped
    );
    assert!(!p.exists());
    assert!(seen.windows(2).all(|w| w[0] <= w[1]), "{seen:?}");
    assert_eq!(seen.last(), Some(&10));
}

#[cfg(unix)]
#[test]
fn a_read_only_file_that_fails_a_check_gets_its_permission_back() {
    use std::os::unix::fs::PermissionsExt;
    let s = Scratch::new();
    let p = s.path("ro");
    fs::write(&p, b"read only").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o444)).unwrap();
    let opts = WipeOptions {
        expected: Some(FileStamp::of(&fs::metadata(&p).unwrap())),
        allow_hard_links: false,
        expected_hash: Some([0u8; 32]), // never matches
    };
    assert_eq!(
        wipe_file(&p, &opts, &mut quiet()),
        WipeOutcome::Failed(WipeFailure::Changed)
    );
    let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o444, "permission put back");
    assert_eq!(fs::read(&p).unwrap(), b"read only");
}

#[test]
fn empty_file_with_expected_hash_and_symlink_dir_in_cleanup() {
    let s = Scratch::new();
    let empty = s.path("zero.bin");
    fs::write(&empty, b"").unwrap();
    let hash: [u8; 32] = Sha256::digest(b"").into();
    let opts = WipeOptions {
        expected: Some(FileStamp::of(&fs::metadata(&empty).unwrap())),
        allow_hard_links: false,
        expected_hash: Some(hash),
    };
    assert_eq!(wipe_file(&empty, &opts, &mut quiet()), WipeOutcome::Wiped);
    assert!(!empty.exists());

    // mtime-only change (same size & inode, no expected_hash) -> Changed.
    let mtime_file = s.path("mtime.bin");
    fs::write(&mtime_file, b"abcd").unwrap();
    let mut stamp = FileStamp::of(&fs::metadata(&mtime_file).unwrap());
    stamp.modified = stamp
        .modified
        .map(|t| t - std::time::Duration::from_secs(60));
    let mtime_opts = WipeOptions {
        expected: Some(stamp),
        allow_hard_links: false,
        expected_hash: None,
    };
    assert_eq!(
        wipe_file(&mtime_file, &mtime_opts, &mut quiet()),
        WipeOutcome::Failed(WipeFailure::Changed)
    );
    assert_eq!(fs::read(&mtime_file).unwrap(), b"abcd");

    // remove_empty_dirs must never remove a symlinked directory or its target.
    #[cfg(unix)]
    {
        let root = s.path("Root");
        let outside = s.path("OutsideEmpty");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let link = root.join("linked_dir");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let removed = remove_empty_dirs(&root, &[link.join("gone.txt")]);
        assert_eq!(removed, 0);
        assert!(link.symlink_metadata().is_ok());
        assert!(outside.is_dir());
    }
}
