//! Integration tests for multi-file and recursive folder `pyxis add`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_pyxis");
const PW: &str = "batch add test pw\n";

fn run(args: &[&str], stdin_text: &str) -> Output {
    let mut child = Command::new(BIN)
        .arg("--password-stdin")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the CLI binary should start");
    match child.stdin.take().unwrap().write_all(stdin_text.as_bytes()) {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        other => other.unwrap(),
    }
    child.wait_with_output().unwrap()
}

fn ok(args: &[&str], stdin_text: &str) -> String {
    let out = run(args, stdin_text);
    assert!(
        out.status.success(),
        "{args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pyxis-add-batch-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn create_synced(vault: &Path) {
    ok(
        &[
            "create",
            s(vault),
            "--synced",
            "--no-padding",
            "--page-size",
            "1024",
            "--strength",
            "low",
        ],
        PW,
    );
}

fn create_container(vault: &Path, pages: &str) {
    ok(
        &[
            "create",
            s(vault),
            "--pages",
            pages,
            "--page-size",
            "1024",
            "--strength",
            "low",
        ],
        PW,
    );
}

#[test]
fn add_folder_recursively_writes_one_root_and_skips_symlinks() {
    let tmp = scratch("folder-synced");
    let vault = tmp.join("vault");
    create_synced(&vault);

    let roots_before = fs::read_dir(vault.join("roots")).unwrap().count();
    assert_eq!(roots_before, 1);

    let photos = tmp.join("Photos");
    fs::create_dir_all(photos.join("2026")).unwrap();
    fs::create_dir_all(photos.join("2025/sub")).unwrap();
    fs::write(photos.join("2026/a.jpg"), b"photo-a").unwrap();
    fs::write(photos.join("2026/b.jpg"), b"photo-b").unwrap();
    fs::write(photos.join("2025/sub/c.jpg"), b"photo-c").unwrap();

    #[cfg(unix)]
    {
        let outside = tmp.join("outside.txt");
        fs::write(&outside, b"do-not-follow").unwrap();
        std::os::unix::fs::symlink(&outside, photos.join("2026/link.txt")).unwrap();
    }

    let out = run(&["add", s(&vault), s(&photos)], PW);
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Added 3 file(s)"), "{stdout}");
    #[cfg(unix)]
    {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("symbolic link"), "{stderr}");
    }

    // All 3 files went into ONE batch commit (1 new root, not 3 or 6).
    let roots_after = fs::read_dir(vault.join("roots")).unwrap().count();
    assert_eq!(roots_after, roots_before + 1);

    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("Photos/2025/sub/c.jpg"), "{listing}");
    assert!(listing.contains("Photos/2026/a.jpg"), "{listing}");
    assert!(listing.contains("Photos/2026/b.jpg"), "{listing}");
    assert!(!listing.contains("link.txt"), "{listing}");
    assert!(listing.contains("3 file(s)"), "{listing}");

    let export_dir = tmp.join("exported");
    fs::create_dir_all(&export_dir).unwrap();
    ok(&["export", s(&vault), "Photos", s(&export_dir)], PW);
    assert_eq!(
        fs::read(export_dir.join("Photos/2026/a.jpg")).unwrap(),
        b"photo-a"
    );
    assert_eq!(
        fs::read(export_dir.join("Photos/2026/b.jpg")).unwrap(),
        b"photo-b"
    );
    assert_eq!(
        fs::read(export_dir.join("Photos/2025/sub/c.jpg")).unwrap(),
        b"photo-c"
    );

    ok(&["check", s(&vault)], PW);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn add_multiple_files_and_into_prefix() {
    let tmp = scratch("multi-into");
    let vault = tmp.join("vault");
    create_synced(&vault);

    let f1 = tmp.join("one.txt");
    let f2 = tmp.join("two.txt");
    fs::write(&f1, b"first").unwrap();
    fs::write(&f2, b"second").unwrap();

    // Invalid --into path fails before touching the vault.
    let bad = run(&["add", s(&vault), s(&f1), "--into", "../escape"], "");
    assert!(!bad.status.success());

    let out = ok(
        &["add", s(&vault), s(&f1), s(&f2), "--into", "Inbox/2026/"],
        PW,
    );
    assert!(out.contains("Added 2 file(s)"), "{out}");

    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("Inbox/2026/one.txt"), "{listing}");
    assert!(listing.contains("Inbox/2026/two.txt"), "{listing}");
    assert!(listing.contains("2 file(s)"), "{listing}");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn add_on_conflict_modes_fail_skip_keep_both_and_replace() {
    let tmp = scratch("conflicts");
    let vault = tmp.join("vault");
    create_synced(&vault);

    let folder = tmp.join("Docs");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("a.txt"), b"v1-a").unwrap();
    fs::write(folder.join("b.txt"), b"v1-b").unwrap();
    ok(&["add", s(&vault), s(&folder)], PW);

    // Modify a.txt and add c.txt on disk.
    fs::write(folder.join("a.txt"), b"v2-a").unwrap();
    fs::write(folder.join("c.txt"), b"v1-c").unwrap();

    // 1. Default (--on-conflict fail): fails before adding anything (c.txt is NOT added).
    let fail = run(&["add", s(&vault), s(&folder)], PW);
    assert!(!fail.status.success());
    let err = String::from_utf8_lossy(&fail.stderr);
    assert!(err.contains("2 name conflict(s)"), "{err}");
    assert!(!ok(&["list", s(&vault)], PW).contains("Docs/c.txt"));

    // 2. --on-conflict skip: skips a.txt & b.txt, adds only c.txt, keeps v1-a.
    let skip_out = ok(&["add", s(&vault), s(&folder), "--on-conflict", "skip"], PW);
    assert!(
        skip_out.contains("Added 1 file(s)") && skip_out.contains("skipped 2 duplicate(s)"),
        "{skip_out}"
    );
    let export1 = tmp.join("exp1");
    fs::create_dir_all(&export1).unwrap();
    ok(&["export", s(&vault), "Docs", s(&export1)], PW);
    assert_eq!(fs::read(export1.join("Docs/a.txt")).unwrap(), b"v1-a");
    assert_eq!(fs::read(export1.join("Docs/c.txt")).unwrap(), b"v1-c");

    // 3. --on-conflict keep-both on a single conflicting file adds "a (2).txt".
    let kb_out = ok(
        &[
            "add",
            s(&vault),
            s(&folder.join("a.txt")),
            "--into",
            "Docs",
            "--on-conflict",
            "keep-both",
        ],
        PW,
    );
    assert!(kb_out.contains("Added 1 file(s)"), "{kb_out}");
    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("Docs/a (2).txt"), "{listing}");

    // 4. --on-conflict replace overwrites Docs/a.txt with v2-a atomically.
    let rep_out = ok(
        &[
            "add",
            s(&vault),
            s(&folder.join("a.txt")),
            "--into",
            "Docs",
            "--on-conflict",
            "replace",
        ],
        PW,
    );
    assert!(rep_out.contains("Replaced 1 file(s)"), "{rep_out}");
    let export2 = tmp.join("exp2");
    fs::create_dir_all(&export2).unwrap();
    ok(&["export", s(&vault), "Docs", s(&export2)], PW);
    assert_eq!(fs::read(export2.join("Docs/a.txt")).unwrap(), b"v2-a");
    assert_eq!(fs::read(export2.join("Docs/b.txt")).unwrap(), b"v1-b");
    assert_eq!(fs::read(export2.join("Docs/c.txt")).unwrap(), b"v1-c");

    ok(&["check", s(&vault)], PW);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn add_folder_wipe_originals_respects_skip_and_hardlinks() {
    let tmp = scratch("wipe-folder");
    let vault = tmp.join("vault");
    create_synced(&vault);

    let folder = tmp.join("Batch");
    fs::create_dir_all(folder.join("sub")).unwrap();
    let f1 = folder.join("one.bin");
    let f2 = folder.join("sub/two.bin");
    fs::write(&f1, b"first payload").unwrap();
    fs::write(&f2, b"second payload").unwrap();

    // First import f1 (kept) so we can verify --on-conflict skip never wipes skipped originals.
    ok(&["add", s(&vault), s(&f1), "--into", "Batch"], PW);

    #[cfg(unix)]
    let linked = {
        let p = folder.join("linked.bin");
        fs::write(&p, b"hardlinked data").unwrap();
        fs::hard_link(&p, tmp.join("other-link.bin")).unwrap();
        p
    };

    let out = run(
        &[
            "add",
            s(&vault),
            s(&folder),
            "--on-conflict",
            "skip",
            "--wipe-originals",
            "--yes",
        ],
        PW,
    );

    #[cfg(unix)]
    {
        // Hardlink refusal makes exit non-zero, while f2 was added and wiped.
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("NOT deleted"), "{stderr}");
        assert!(linked.is_file(), "hardlinked original must never be wiped");
    }
    #[cfg(not(unix))]
    assert!(out.status.success());

    // Skipped file (f1) must NOT be wiped; newly added regular file (f2) MUST be wiped.
    assert!(f1.is_file(), "skipped duplicate must never be wiped");
    assert!(!f2.exists(), "newly added file should be wiped");

    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("Batch/one.bin"), "{listing}");
    assert!(listing.contains("Batch/sub/two.bin"), "{listing}");
    #[cfg(unix)]
    assert!(listing.contains("Batch/linked.bin"), "{listing}");

    ok(&["check", s(&vault)], PW);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn add_folder_skips_vault_inside_source_and_refuses_vault_itself() {
    let tmp = scratch("self-vault");
    let parent = tmp.join("work");
    let vault = parent.join("my-vault");
    fs::create_dir_all(&parent).unwrap();
    create_synced(&vault);
    fs::write(parent.join("keep.txt"), b"hello").unwrap();

    // Passing the vault itself as source is refused.
    let direct = run(&["add", s(&vault), s(&vault)], PW);
    assert!(!direct.status.success());

    // Passing a parent folder that contains the vault skips the vault itself.
    let out = run(&["add", s(&vault), s(&parent)], PW);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("work/keep.txt"), "{listing}");
    assert!(!listing.contains("vault.pxh"), "{listing}");
    assert!(listing.contains("1 file(s)"), "{listing}");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn add_folder_auto_grows_single_file_container() {
    let tmp = scratch("autogrow-folder");
    let vault = tmp.join("vault");
    create_container(&vault, "8");

    let folder = tmp.join("Many");
    fs::create_dir_all(&folder).unwrap();
    for i in 0..10u8 {
        fs::write(folder.join(format!("file-{i:02}.bin")), vec![i; 2_500]).unwrap();
    }

    // Without --auto-grow it fails and suggests --auto-grow.
    let fail = run(&["add", s(&vault), s(&folder)], PW);
    assert!(!fail.status.success());
    let err = String::from_utf8_lossy(&fail.stderr);
    assert!(err.contains("--auto-grow"), "{err}");

    // With --auto-grow + --on-conflict skip (in case early files fit before growth failed),
    // every file ends up in the vault cleanly.
    ok(
        &[
            "add",
            s(&vault),
            s(&folder),
            "--auto-grow",
            "--on-conflict",
            "skip",
        ],
        PW,
    );
    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("10 file(s)"), "{listing}");
    ok(&["check", s(&vault)], PW);

    let _ = fs::remove_dir_all(&tmp);
}
