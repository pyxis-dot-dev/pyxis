//! CLI tests for container vaults.

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_pyxis");
const PW: &str = "test password one\n";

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
    let dir = std::env::temp_dir().join(format!("pyxis-container-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn id_of(listing: &str, name: &str) -> String {
    listing
        .lines()
        .find(|l| l.ends_with(name))
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or_else(|| panic!("{name} not in listing:\n{listing}"))
        .to_owned()
}

fn create_container(vault: &Path, algorithm: Option<&str>) {
    let mut args = vec![
        "create",
        s(vault),
        "--pages",
        "16",
        "--page-size",
        "1024",
        "--strength",
        "low",
    ];
    if let Some(alg) = algorithm {
        args.extend(["--algorithm", alg]);
    }
    let out = ok(&args, PW);
    assert!(out.contains("container"), "{out}");
    assert!(out.contains("16 pages"));
}

fn round_trip(algorithm: Option<&str>, display_name: &str) {
    let tmp = scratch(algorithm.unwrap_or("default"));
    let vault = tmp.join("vault");
    let data: Vec<u8> = (0..2_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let input = tmp.join("photo.bin");
    fs::write(&input, &data).unwrap();

    create_container(&vault, algorithm);
    assert!(vault.join("vault.pxc").is_file());
    assert_eq!(fs::read(vault.join("vault.pxh")).unwrap()[4], 3);

    let info = ok(&["info", s(&vault)], "");
    assert!(info.contains(display_name), "{info}");
    assert!(info.contains("container (version 3)"), "{info}");
    assert!(info.contains("Key slots:  1"), "{info}");
    assert!(
        !info.contains("photo.bin"),
        "info without unlock must not print secret names:\n{info}"
    );
    assert!(
        info.contains("encrypted; use --check-index") || info.contains("Files:      (encrypted"),
        "{info}"
    );

    ok(&["add", s(&vault), s(&input)], PW);
    let names: Vec<_> = fs::read_dir(&vault)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names
            .iter()
            .all(|n| n == "vault.pxh" || n == "vault.pxc" || n == ".pyxis.lock"),
        "unexpected file or leftover temp in the vault folder: {names:?}"
    );

    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains(display_name), "{listing}");
    assert!(listing.contains("photo.bin"), "{listing}");
    let entry_id = id_of(&listing, "photo.bin");

    let extracted = tmp.join("out.bin");
    ok(&["extract", s(&vault), &entry_id, s(&extracted)], PW);
    assert_eq!(fs::read(&extracted).unwrap(), data);

    let dest = tmp.join("export");
    fs::create_dir_all(&dest).unwrap();
    ok(&["export", s(&vault), "photo.bin", s(&dest)], PW);
    assert_eq!(fs::read(dest.join("photo.bin")).unwrap(), data);

    // Decrypted/extracted plaintext is owner-only, like every Pyxis file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode_of = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_of(&extracted), 0o600, "extracted output");
        assert_eq!(mode_of(&dest.join("photo.bin")), 0o600, "exported output");
    }

    let bad = run(
        &["extract", s(&vault), &entry_id, s(&tmp.join("bad.bin"))],
        "nope\n",
    );
    assert!(!bad.status.success());
    assert!(!tmp.join("bad.bin").exists());

    let rekeyed = ok(&["rekey", s(&vault)], PW);
    assert!(
        rekeyed.contains("Rekeyed") || rekeyed.contains("re-encrypted"),
        "{rekeyed}"
    );
    let extracted_after = tmp.join("out-after-rekey.bin");
    ok(&["extract", s(&vault), &entry_id, s(&extracted_after)], PW);
    assert_eq!(fs::read(&extracted_after).unwrap(), data);

    ok(&["rm", s(&vault), "photo.bin"], PW);
    let listing = ok(&["list", s(&vault)], PW);
    assert!(!listing.contains("photo.bin"), "{listing}");
    assert!(listing.contains("0 file(s)"), "{listing}");

    ok(
        &["passwd", s(&vault)],
        "test password one\ntest password two\n",
    );
    let listing = ok(&["list", s(&vault)], "test password two\n");
    assert!(listing.contains("0 file(s)"), "{listing}");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn container_round_trip_xchacha() {
    round_trip(None, "XChaCha20-Poly1305");
}

#[test]
fn container_round_trip_aes() {
    round_trip(Some("aes256gcm"), "AES-256-GCM");
}

#[test]
fn container_add_without_auto_grow_fails_and_suggests_grow() {
    let tmp = scratch("full");
    let vault = tmp.join("vault");
    ok(
        &[
            "create",
            s(&vault),
            "--pages",
            "8",
            "--page-size",
            "1024",
            "--strength",
            "low",
        ],
        PW,
    );
    let small = tmp.join("small.bin");
    fs::write(&small, b"keep-me").unwrap();
    ok(&["add", s(&vault), s(&small)], PW);
    assert_eq!(
        fs::metadata(vault.join("vault.pxc")).unwrap().len(),
        10 * 1024
    );
    let huge = tmp.join("huge.bin");
    fs::write(&huge, vec![7u8; 20_000]).unwrap();
    let out = run(&["add", s(&vault), s(&huge)], PW);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("needs to grow") || err.contains("Grow first"),
        "{err}"
    );
    assert!(err.contains("pyxis grow"), "{err}");
    assert!(err.contains("--auto-grow"), "{err}");
    // Nothing was added; the reserved file and the first entry stay.
    assert_eq!(
        fs::metadata(vault.join("vault.pxc")).unwrap().len(),
        10 * 1024
    );
    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("small.bin"), "{listing}");
    assert!(!listing.contains("huge.bin"), "{listing}");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn container_add_auto_grows_and_keeps_existing_files() {
    let tmp = scratch("autogrow");
    let vault = tmp.join("vault");
    ok(
        &[
            "create",
            s(&vault),
            "--pages",
            "8",
            "--page-size",
            "1024",
            "--strength",
            "low",
        ],
        PW,
    );
    let small = tmp.join("small.bin");
    fs::write(&small, b"keep-me").unwrap();
    ok(&["add", s(&vault), s(&small)], PW);
    let huge = tmp.join("huge.bin");
    fs::write(&huge, vec![7u8; 20_000]).unwrap();
    // 20 KiB needs more than 8 pages; --auto-grow snaps to the smallest
    // fitting bucket (32 pages of 1 KiB, plus two superblock slots).
    ok(&["add", "--auto-grow", s(&vault), s(&huge)], PW);
    assert_eq!(
        fs::metadata(vault.join("vault.pxc")).unwrap().len(),
        34 * 1024
    );
    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("small.bin"), "{listing}");
    assert!(listing.contains("huge.bin"), "{listing}");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn container_degraded_refuses_writes() {
    let tmp = scratch("degraded");
    let vault = tmp.join("vault");
    create_container(&vault, None);
    let input = tmp.join("kept.bin");
    fs::write(&input, b"data").unwrap();
    ok(&["add", s(&vault), s(&input)], PW);

    // After the first commit the new generation is in slot 1 (offset = page size).
    let path = vault.join("vault.pxc");
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.seek(SeekFrom::Start(1024 + 50)).unwrap();
    let mut b = [0u8; 1];
    file.read_exact(&mut b).unwrap();
    b[0] ^= 0xff;
    file.seek(SeekFrom::Start(1024 + 50)).unwrap();
    file.write_all(&b).unwrap();
    drop(file);

    let listing = run(&["list", s(&vault)], PW);
    assert!(
        listing.status.success(),
        "{}",
        String::from_utf8_lossy(&listing.stderr)
    );

    let extra = tmp.join("nope.bin");
    fs::write(&extra, b"x").unwrap();
    let add = run(&["add", s(&vault), s(&extra)], PW);
    assert!(!add.status.success());
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(
        err.contains("do not both check out")
            || err.contains("recovered")
            || err.contains("uncertain"),
        "{err}"
    );
    assert_eq!(fs::read(&extra).unwrap(), b"x");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn container_busy_is_reported() {
    let tmp = scratch("busy");
    let vault = tmp.join("vault");
    create_container(&vault, None);
    let _lock = pyxis_core::store::VaultLock::try_exclusive(&vault)
        .unwrap()
        .expect("lock should be free");
    let listing = run(&["list", s(&vault)], PW);
    assert!(!listing.status.success());
    let err = String::from_utf8_lossy(&listing.stderr);
    assert!(err.to_lowercase().contains("already open"), "{err}");
    drop(_lock);
    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn container_refuses_unknown_length_special_file() {
    let tmp = scratch("fifo");
    let vault = tmp.join("vault");
    create_container(&vault, None);
    let fifo = tmp.join("pipe");
    let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
    if !status.success() {
        let _ = fs::remove_dir_all(&tmp);
        return;
    }
    let add = run(&["add", s(&vault), s(&fifo)], PW);
    assert!(!add.status.success());
    let err = String::from_utf8_lossy(&add.stderr);
    assert!(
        err.contains("known size") || err.contains("regular file"),
        "{err}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn container_mv_cp_and_passwd() {
    let tmp = scratch("mv-cp");
    let vault = tmp.join("vault");
    create_container(&vault, None);
    let input = tmp.join("photo.bin");
    let data = b"hello-container-copy";
    fs::write(&input, data).unwrap();
    ok(&["add", s(&vault), s(&input)], PW);

    ok(&["mv", s(&vault), "photo.bin", "renamed.bin"], PW);
    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("renamed.bin"), "{listing}");
    assert!(!listing.contains("photo.bin"), "{listing}");

    // A second file is needed for a real conflict; trying to collide must fail.
    let other = tmp.join("other.bin");
    fs::write(&other, b"other").unwrap();
    ok(&["add", s(&vault), s(&other)], PW);
    let clash = run(&["mv", s(&vault), "other.bin", "renamed.bin"], PW);
    assert!(!clash.status.success());
    let err = String::from_utf8_lossy(&clash.stderr);
    assert!(
        err.contains("conflict") || err.contains("already exists"),
        "{err}"
    );

    ok(&["cp", s(&vault), "renamed.bin", "copy.bin"], PW);
    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("renamed.bin"), "{listing}");
    assert!(listing.contains("copy.bin"), "{listing}");

    ok(&["rm", s(&vault), "renamed.bin"], PW);
    let dest = tmp.join("exported");
    fs::create_dir_all(&dest).unwrap();
    ok(&["export", s(&vault), "copy.bin", s(&dest)], PW);
    assert_eq!(fs::read(dest.join("copy.bin")).unwrap(), data);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn container_mkdir_and_tags() {
    let tmp = scratch("mkdir-tags");
    let vault = tmp.join("vault");
    create_container(&vault, None);
    ok(&["mkdir", s(&vault), "album"], PW);
    ok(&["mkdir", s(&vault), "album/2024"], PW);
    let input = tmp.join("photo.bin");
    fs::write(&input, b"hello-tags").unwrap();
    ok(&["add", s(&vault), s(&input)], PW);
    ok(&["mv", s(&vault), "photo.bin", "album/2024/photo.bin"], PW);

    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.lines().any(|l| l.ends_with("album/")), "{listing}");
    assert!(
        listing.lines().any(|l| l.ends_with("album/2024/")),
        "{listing}"
    );
    assert!(listing.contains("album/2024/photo.bin"), "{listing}");

    ok(&["tag", "add", s(&vault), "beach", "album"], PW);
    let tagged = ok(&["list", s(&vault), "--tag", "beach"], PW);
    assert!(tagged.contains("album/2024/photo.bin"), "{tagged}");
    assert!(
        !tagged
            .lines()
            .any(|l| l.ends_with("album/") || l.ends_with("album/2024/")),
        "{tagged}"
    );

    let tags = ok(&["tag", "list", s(&vault)], PW);
    assert!(tags.contains("beach"), "{tags}");
    let one = ok(&["tag", "list", s(&vault), "album/2024/photo.bin"], PW);
    assert!(one.contains("beach"), "{one}");

    ok(&["mv", s(&vault), "album", "holiday"], PW);
    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("holiday/2024/photo.bin"), "{listing}");
    assert!(!listing.contains("album/2024/photo.bin"), "{listing}");
    let tagged = ok(&["list", s(&vault), "--tag", "beach"], PW);
    assert!(tagged.contains("holiday/2024/photo.bin"), "{tagged}");

    ok(&["rm", "-r", s(&vault), "holiday"], PW);
    let listing = ok(&["list", s(&vault)], PW);
    assert!(!listing.contains("holiday"), "{listing}");
    let tags = ok(&["tag", "list", s(&vault)], PW);
    assert!(
        tags.contains("0 tag(s)") || tags.contains("0 tag"),
        "{tags}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn a_deleted_file_can_be_restored_until_the_trash_is_emptied() {
    let tmp = scratch("trash");
    let vault = tmp.join("vault");
    create_container(&vault, None);
    let input = tmp.join("photo.bin");
    fs::write(&input, b"hello-trash").unwrap();
    ok(&["add", s(&vault), s(&input), "--into", "album"], PW);

    ok(&["rm", "-r", "--trash", s(&vault), "album"], PW);
    assert!(!ok(&["list", s(&vault)], PW).contains("photo.bin"));
    let trash = ok(&["trash", "list", s(&vault)], PW);
    assert!(trash.contains("0 days ago"), "{trash}");
    assert!(trash.contains("album/photo.bin"), "{trash}");

    // Another file has that name now.
    ok(&["add", s(&vault), s(&input), "--into", "album"], PW);
    let restored = ok(&["trash", "restore", s(&vault), "album"], PW);
    assert!(restored.contains("album/photo (2).bin"), "{restored}");
    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("2 file(s)"), "{listing}");

    ok(&["rm", "--trash", s(&vault), "album/photo.bin"], PW);
    ok(&["trash", "empty", s(&vault)], PW);
    let trash = ok(&["trash", "list", s(&vault)], PW);
    assert!(trash.contains("0 file(s)"), "{trash}");
    let gone = run(&["trash", "restore", s(&vault), "album"], PW);
    assert!(!gone.status.success());
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn grow_snaps_to_a_bucket_and_reopen_keeps_files() {
    let tmp = scratch("grow");
    let vault = tmp.join("vault");
    create_container(&vault, None);
    let input = tmp.join("photo.bin");
    fs::write(&input, b"grow-me").unwrap();
    ok(&["add", s(&vault), s(&input)], PW);

    let before = fs::metadata(vault.join("vault.pxc")).unwrap().len();
    assert_eq!(before, 18 * 1024);

    let out = ok(&["grow", s(&vault), "--to-pages", "32"], PW);
    assert!(out.contains("Grew reserved capacity"), "{out}");
    assert!(out.contains("32 pages"), "{out}");
    assert_eq!(
        fs::metadata(vault.join("vault.pxc")).unwrap().len(),
        34 * 1024
    );

    // Every capacity line reports the grown size, never the header's
    // create-time count (16 pages).
    let info = ok(&["info", s(&vault)], "");
    assert!(info.contains("Reserved:   32 pages"), "{info}");
    assert!(!info.contains("16 pages"), "{info}");
    assert!(!info.contains("Header:"), "{info}");
    let info = ok(&["info", s(&vault), "--check-index"], PW);
    assert!(info.contains("Reserved:   32 pages"), "{info}");
    assert!(info.contains("Live:       32 pages"), "{info}");
    assert!(!info.contains("16 pages"), "{info}");

    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("photo.bin"), "{listing}");

    // --by also snaps up (16 more 1 KiB pages -> still 32, already there).
    let again = ok(&["grow", s(&vault), "--to", "32K"], PW);
    assert!(again.contains("already"), "{again}");

    let by = ok(&["grow", s(&vault), "--by", "16K"], PW);
    assert!(by.contains("48 pages"), "{by}");
    assert_eq!(
        fs::metadata(vault.join("vault.pxc")).unwrap().len(),
        50 * 1024
    );

    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("photo.bin"), "{listing}");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn compact_shrinks_to_bucket_and_reopen_keeps_files() {
    let tmp = scratch("compact");
    let vault = tmp.join("vault");
    create_container(&vault, None);
    let input = tmp.join("photo.bin");
    fs::write(&input, b"compact-me").unwrap();
    ok(&["add", s(&vault), s(&input)], PW);

    // Grow first so there is room to compact down.
    ok(&["grow", s(&vault), "--to-pages", "48"], PW);
    assert_eq!(
        fs::metadata(vault.join("vault.pxc")).unwrap().len(),
        50 * 1024
    );

    let out = ok(&["compact", s(&vault)], PW);
    assert!(out.contains("Compacted reserved capacity"), "{out}");
    assert!(out.contains("8 pages"), "{out}");
    assert_eq!(
        fs::metadata(vault.join("vault.pxc")).unwrap().len(),
        10 * 1024
    );

    let info = ok(&["info", s(&vault), "--check-index"], PW);
    assert!(info.contains("Reserved:   8 pages"), "{info}");
    assert!(info.contains("Live:       8 pages"), "{info}");

    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("photo.bin"), "{listing}");
    let id = id_of(&listing, "photo.bin");
    let out_file = tmp.join("out.bin");
    ok(&["extract", s(&vault), &id, s(&out_file)], PW);
    assert_eq!(fs::read(&out_file).unwrap(), b"compact-me");

    let again = ok(&["compact", s(&vault)], PW);
    assert!(again.contains("already as compact as possible"), "{again}");

    let _ = fs::remove_dir_all(&tmp);
}

fn patch_byte(path: &Path, offset: u64) {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut b = [0u8; 1];
    file.read_exact(&mut b).unwrap();
    b[0] ^= 0xff;
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.write_all(&b).unwrap();
}

#[test]
fn container_check_and_recover() {
    let tmp = scratch("check-recover");
    let vault = tmp.join("vault");
    create_container(&vault, None);
    let input = tmp.join("photo.bin");
    fs::write(&input, b"picture-bytes").unwrap();
    ok(&["add", s(&vault), s(&input)], PW);
    let keep = tmp.join("keep.bin");
    fs::write(&keep, b"still-good").unwrap();
    ok(&["add", s(&vault), s(&keep)], PW);

    let report = ok(&["check", s(&vault)], PW);
    assert!(report.contains("photo.bin"), "{report}");
    assert!(report.contains("keep.bin"), "{report}");
    assert!(report.contains("checked out"), "{report}");

    // Damage the older superblock (slot 0 after two adds is the newest;
    // slot 1 is the previous generation). Flip slot 1 so the live
    // generation stays readable and the container opens degraded.
    patch_byte(&vault.join("vault.pxc"), 1024 + 50);
    let before = fs::read(vault.join("vault.pxc")).unwrap();

    let checked = run(&["check", s(&vault)], PW);
    assert!(!checked.status.success());
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&checked.stdout),
        String::from_utf8_lossy(&checked.stderr)
    );
    assert!(out.contains("degraded"), "{out}");
    assert!(out.contains("photo.bin"), "{out}");
    assert!(out.contains("keep.bin"), "{out}");
    assert!(out.contains("recover"), "{out}");

    let dest = tmp.join("recovered");
    let recovered = ok(&["recover", s(&vault), s(&dest)], PW);
    assert!(recovered.contains("Recovered"), "{recovered}");
    assert_eq!(
        fs::read(vault.join("vault.pxc")).unwrap(),
        before,
        "source container was modified"
    );

    let listing = ok(&["list", s(&dest)], PW);
    assert!(listing.contains("photo.bin"), "{listing}");
    assert!(listing.contains("keep.bin"), "{listing}");
    let id = id_of(&listing, "photo.bin");
    let out = tmp.join("out.bin");
    ok(&["extract", s(&dest), &id, s(&out)], PW);
    assert_eq!(fs::read(&out).unwrap(), b"picture-bytes");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn container_keyfile_2fa_and_recovery_key_cli() {
    let tmp = scratch("keyfile-recovery");
    let vault = tmp.join("vault");
    let keyfile = tmp.join("my.keyfile");

    // 1. Generate a 64-byte random keyfile.
    ok(&["keyfile", "generate", s(&keyfile)], "");
    assert_eq!(fs::metadata(&keyfile).unwrap().len(), 64);

    // 2. Create a Keyfile 2FA vault using --keyfile.
    ok(
        &[
            "create",
            s(&vault),
            "--strength",
            "low",
            "--pages",
            "8",
            "--page-size",
            "16384",
            "--keyfile",
            s(&keyfile),
        ],
        PW,
    );

    // 3. `pyxis info` reports Keyfile 2FA without needing a password.
    let info = ok(&["info", s(&vault)], "");
    assert!(info.contains("Keyfile 2FA: required"), "{info}");
    assert!(info.contains("Recovery:   none"), "{info}");

    // 4. Listing without --keyfile fails with keyfile-required.
    let missing = run(&["list", s(&vault)], PW);
    assert!(!missing.status.success());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("keyfile-required"), "{stderr}");

    // 5. Add a file using --keyfile, then create a Recovery Key.
    let sample = tmp.join("secret.txt");
    fs::write(&sample, b"phase3-cli-payload").unwrap();
    ok(
        &["add", s(&vault), s(&sample), "--keyfile", s(&keyfile)],
        PW,
    );

    let rec_out = ok(
        &["recovery", "create", s(&vault), "--keyfile", s(&keyfile)],
        PW,
    );
    let rec_key = rec_out.trim();
    assert!(rec_key.starts_with("PYXIS-"), "{rec_key}");

    let info2 = ok(&["info", s(&vault)], "");
    assert!(info2.contains("Recovery:   enabled"), "{info2}");

    // 6. Emergency recovery resets password & clears keyfile 2FA and recovery slot.
    let new_pw = "emergency reset password\n";
    let unlock_stdin = format!("{rec_key}\n{new_pw}");
    ok(&["recovery", "unlock", s(&vault)], &unlock_stdin);

    let info3 = ok(&["info", s(&vault)], "");
    assert!(info3.contains("Keyfile 2FA: none"), "{info3}");
    assert!(info3.contains("Recovery:   none"), "{info3}");

    // 7. Vault now opens with the new password alone and retains all files.
    let listing = ok(&["list", s(&vault)], new_pw);
    assert!(listing.contains("secret.txt"), "{listing}");

    // 8. Re-add and remove recovery key cleanly.
    ok(&["recovery", "create", s(&vault)], new_pw);
    ok(&["recovery", "remove", s(&vault)], new_pw);
    let info4 = ok(&["info", s(&vault)], "");
    assert!(info4.contains("Recovery:   none"), "{info4}");

    let _ = fs::remove_dir_all(&tmp);
}

fn copy_vault(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for file in ["vault.pxh", "vault.pxc"] {
        fs::copy(from.join(file), to.join(file)).unwrap();
    }
}

#[test]
fn container_merge_takes_in_a_conflict_copy() {
    let tmp = scratch("merge");
    let (vault, laptop) = (tmp.join("vault"), tmp.join("laptop"));
    create_container(&vault, None);
    let put = |vault: &Path, name: &str, data: &str| {
        let file = tmp.join(name);
        fs::write(&file, data).unwrap();
        ok(&["add", s(vault), s(&file), "--auto-grow"], PW);
    };
    put(&vault, "old.txt", "will be deleted");
    put(&vault, "keep.txt", "stays");
    copy_vault(&vault, &laptop);
    put(&laptop, "new.txt", "from the laptop");
    ok(&["rm", s(&laptop), "old.txt"], PW);
    put(&vault, "mine.txt", "from here");

    let copy = vault.join("vault (conflicted copy).pxc");
    fs::copy(laptop.join("vault.pxc"), &copy).unwrap();
    assert!(ok(&["info", s(&vault)], "").contains("conflicted copy"));
    let names = |vault: &Path| -> Vec<String> {
        let listing = ok(&["list", s(vault)], PW);
        let files = listing.lines().filter(|l| l.contains(" bytes "));
        files
            .map(|l| l.split_whitespace().last().unwrap().to_owned())
            .collect()
    };

    let before = fs::read(vault.join("vault.pxc")).unwrap();
    let out = ok(&["merge", s(&vault), s(&copy), "--dry-run"], PW);
    assert!(out.contains("New (1):\n  new.txt\n"), "{out}");
    let deleted = "Deleted in the other copy (1):\n  old.txt\n";
    assert!(out.contains(deleted), "{out}");
    assert!(out.contains("Nothing was changed"), "{out}");
    assert!(fs::read(vault.join("vault.pxc")).unwrap() == before);

    let out = ok(&["merge", s(&vault), s(&copy)], PW);
    assert!(
        out.contains(deleted) && out.contains("you can delete it"),
        "{out}"
    );
    assert_eq!(names(&vault), ["keep.txt", "mine.txt", "new.txt"]);
    assert!(copy.is_file());
    let out = ok(&["merge", s(&vault), s(&copy)], PW);
    assert!(out.contains("nothing new"), "{out}");

    // A folder with the same key needs no second password. It is not
    // something to delete, and neither is the file in it.
    let live = vault.join("vault.pxc");
    let out = ok(&["merge", s(&laptop), s(&live)], PW);
    assert!(
        out.contains("Merged.") && !out.contains("delete it"),
        "{out}"
    );
    ok(&["merge", s(&laptop), s(&vault)], PW);
    assert_eq!(names(&laptop), names(&vault));

    for same in [&vault, &vault.join("vault.pxc")] {
        let out = run(&["merge", s(&vault), s(same)], PW);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(err.contains("the vault itself"), "{err}");
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn container_merge_keeps_both_versions_and_opens_another_vault() {
    let tmp = scratch("merge-both");
    let (vault, laptop) = (tmp.join("vault"), tmp.join("laptop"));
    create_container(&vault, None);
    let note = tmp.join("note.txt");
    let put = |vault: &Path, data: &str, pw: &str| {
        fs::write(&note, data).unwrap();
        ok(&["add", s(vault), s(&note)], pw);
    };
    copy_vault(&vault, &laptop);
    put(&vault, "from here", PW);
    put(&laptop, "from the laptop", PW);
    let out = ok(&["merge", s(&vault), s(&laptop)], PW);
    // Two files with one name: both are there, and one gets another name.
    assert!(out.contains("New (1):\n  note"), "{out}");
    let listing = ok(&["list", s(&vault)], PW);
    assert!(listing.contains("2 file(s)"), "{listing}");

    // Not a copy of this vault: refused as a file, added as a folder with
    // its own password.
    let other = tmp.join("other");
    let other_pw = "another password\n";
    let args = ["create", s(&other), "--pages", "16", "--page-size", "1024"];
    ok(&[&args[..], &["--strength", "low"]].concat(), other_pw);
    put(&other, "a third note", other_pw);
    let file = other.join("vault.pxc");
    let refused = run(&["merge", s(&vault), s(&file)], PW);
    let err = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(err.contains("not a copy of this vault"), "{err}");
    let refused = run(&["merge", s(&vault), s(&other)], &format!("{PW}{PW}"));
    let err = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(err.contains("ouldn't unlock the other vault"), "{err}");
    let both = format!("{PW}{other_pw}");
    let out = ok(&["merge", s(&vault), s(&other)], &both);
    assert!(out.contains("This is another vault"), "{out}");
    assert!(ok(&["list", s(&vault)], PW).contains("3 file(s)"));
    let _ = fs::remove_dir_all(&tmp);
}

/// What a sync app does with files that never change: takes over what is not
/// here yet.
fn sync_folder(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for item in fs::read_dir(from).unwrap() {
        let item = item.unwrap();
        let target = to.join(item.file_name());
        if item.file_type().unwrap().is_dir() {
            sync_folder(&item.path(), &target);
        } else if !target.exists() {
            fs::copy(item.path(), target).unwrap();
        }
    }
}

fn stderr_of(args: &[&str]) -> String {
    let out = run(args, PW);
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn synced_vault_merges_what_two_devices_saved() {
    let tmp = scratch("synced");
    let (vault, laptop) = (tmp.join("vault"), tmp.join("laptop"));
    let args = ["create", s(&vault), "--synced", "--strength", "low"];
    let out = ok(&[&args[..], &["--page-size", "1024"]].concat(), PW);
    assert!(out.contains("for a synced folder, padded"), "{out}");
    assert!(!vault.join("vault.pxc").exists());
    let info = ok(&["info", s(&vault), "--check-index"], PW);
    assert!(info.contains("In use:"), "{info}");

    let put = |vault: &Path, name: &str, data: &str| {
        let file = tmp.join(name);
        fs::write(&file, data).unwrap();
        ok(&["add", s(vault), s(&file)], PW);
    };
    put(&vault, "first.txt", "on both");
    sync_folder(&vault, &laptop);
    put(&laptop, "theirs.txt", "from the laptop");
    put(&vault, "mine.txt", "from here");
    sync_folder(&laptop, &vault);

    let warning = stderr_of(&["list", s(&vault)]);
    assert!(warning.contains("Run `pyxis merge`"), "{warning}");
    let report = run(&["check", s(&vault)], PW);
    assert!(!report.status.success());
    let report = String::from_utf8(report.stdout).unwrap();
    assert!(!report.contains("slot"), "{report}");
    assert!(report.contains("not completely"), "{report}");

    let recovered = tmp.join("recovered");
    let out = ok(&["recover", s(&vault), s(&recovered)], PW);
    assert!(out.contains("1 state(s) that other devices"), "{out}");
    let new = tmp.join("new");
    let new_key = ["convert", s(&vault), s(&new), "--to", "synced"];
    let refused = stderr_of(&new_key);
    assert!(refused.contains("merge what other devices"), "{refused}");

    let out = ok(&["merge", s(&vault), "--dry-run"], PW);
    assert!(out.contains("New (1):"), "{out}");
    assert!(ok(&["list", s(&vault)], PW).contains("2 file(s)"));
    ok(&["merge", s(&vault)], PW);
    assert!(ok(&["merge", s(&vault)], PW).contains("nothing to merge"));
    assert!(ok(&["list", s(&vault)], PW).contains("3 file(s)"));
    assert!(ok(&["check", s(&vault)], PW).contains("completely"));
    ok(&new_key, PW);
    assert!(ok(&["list", s(&new)], PW).contains("3 file(s)"));
    assert!(stderr_of(&["rekey", s(&vault)]).contains("Copy it into a new vault"));

    // The laptop gets the merged state, but not all of the data.
    sync_folder(&vault, &laptop);
    let packs = fs::read_dir(laptop.join("packs")).unwrap();
    for pack in packs {
        fs::remove_file(pack.unwrap().path()).unwrap();
    }
    let missing = run(&["list", s(&laptop)], PW);
    let missing = String::from_utf8_lossy(&missing.stderr).into_owned();
    assert!(missing.contains("(not-synced)"), "{missing}");

    for args in [
        &["merge", s(&laptop), s(&laptop)][..],
        &["grow", s(&vault), "--to-pages", "64"],
        &["compact", s(&vault)],
        &["rekey", s(&vault)],
    ] {
        assert!(!run(args, PW).status.success(), "{args:?}");
    }
    assert!(ok(&["list", s(&vault)], PW).contains("3 file(s)"));
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn synced_vault_merges_by_itself_and_is_compacted() {
    let tmp = scratch("synced-compact");
    let (vault, laptop) = (tmp.join("vault"), tmp.join("laptop"));
    let args = ["create", s(&vault), "--synced", "--strength", "low"];
    ok(&[&args[..], &["--page-size", "1024"]].concat(), PW);
    let put = |vault: &Path, name: &str, len: usize| {
        let file = tmp.join(name);
        fs::write(&file, vec![7; len]).unwrap();
        let out = run(&["add", s(vault), s(&file)], PW);
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    put(&vault, "first.bin", 100_000);
    sync_folder(&vault, &laptop);
    put(&laptop, "theirs.bin", 100);
    put(&vault, "mine.bin", 100);
    sync_folder(&laptop, &vault);
    let note = put(&vault, "later.bin", 100);
    assert!(note.contains("Merged what other devices saved"), "{note}");
    assert!(ok(&["list", s(&vault)], PW).contains("4 file(s)"));
    ok(&["rm", s(&vault), "first.bin"], PW);

    // Deleting a folder does not take along what nobody here has seen.
    ok(&["mkdir", s(&vault), "trip"], PW);
    ok(&["mv", s(&vault), "mine.bin", "trip/"], PW);
    fs::remove_dir_all(&laptop).unwrap();
    sync_folder(&vault, &laptop);
    ok(&["cp", s(&laptop), "theirs.bin", "trip/theirs.bin"], PW);
    // One save more than on the laptop, so this is the state that opens.
    ok(&["mkdir", s(&vault), "here"], PW);
    ok(&["mkdir", s(&vault), "here too"], PW);
    sync_folder(&laptop, &vault);
    assert!(!ok(&["list", s(&vault)], PW).contains("trip/theirs.bin"));
    let out = run(&["rm", s(&vault), "trip", "-r"], PW);
    assert!(out.status.success());
    let note = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(note.contains("still there"), "{note}");
    let list = ok(&["list", s(&vault)], PW);
    assert!(
        list.contains("trip/theirs.bin") && !list.contains("mine.bin"),
        "{list}"
    );

    let size = || -> u64 {
        let packs = fs::read_dir(vault.join("packs")).unwrap();
        packs.map(|p| p.unwrap().metadata().unwrap().len()).sum()
    };
    let before = size();
    let refused = stderr_of(&["compact", s(&vault)]);
    assert!(refused.contains("needs --yes"), "{refused}");
    let part = vault.join(format!("roots/{}.pxr", "5".repeat(32)));
    fs::write(&part, "part of a file").unwrap();
    assert_eq!(size(), before);
    let out = ok(&["compact", s(&vault), "--yes", "--drop-unread"], PW);
    assert!(out.contains("Compacted."), "{out}");
    assert!(size() < before);
    // It has just come, so the rest of it may be on its way.
    assert!(part.exists());
    fs::remove_file(part).unwrap();
    assert!(ok(&["list", s(&vault)], PW).contains("3 file(s)"));
    let out = ok(&["compact", s(&vault), "--yes"], PW);
    assert!(out.contains("as small as it can be"), "{out}");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn convert_makes_a_new_vault_with_the_other_layout() {
    let tmp = scratch("convert");
    let (single, synced, back) = (tmp.join("single"), tmp.join("synced"), tmp.join("back"));
    create_container(&single, None);
    let note = tmp.join("note.txt");
    fs::write(&note, "some text").unwrap();
    ok(&["add", s(&single), s(&note)], PW);
    ok(&["tag", "add", s(&single), "blue", "note.txt"], PW);
    ok(&["mkdir", s(&single), "empty"], PW);
    ok(&["recovery", "create", s(&single)], PW);

    let to_synced = ["convert", s(&single), s(&synced), "--to", "synced"];
    let out = ok(&to_synced, PW);
    assert!(out.contains("Copied 2 entries"), "{out}");
    assert!(out.contains("no recovery key"), "{out}");
    assert!(synced.join("packs").is_dir() && !synced.join("vault.pxc").exists());
    assert!(!run(&to_synced, PW).status.success(), "never overwrites");
    ok(&["convert", s(&synced), s(&back), "--to", "single"], PW);
    assert!(back.join("vault.pxc").is_file() && !back.join("packs").exists());

    for vault in [&single, &synced, &back] {
        let listing = ok(&["list", s(vault), "--tag", "blue"], PW);
        assert!(listing.contains("note.txt"), "{listing}");
        let dest = tmp.join("out");
        fs::create_dir_all(&dest).unwrap();
        ok(&["export", s(vault), "note.txt", s(&dest)], PW);
        assert_eq!(fs::read(dest.join("note.txt")).unwrap(), b"some text");
        fs::remove_dir_all(&dest).unwrap();
        ok(&["check", s(vault)], PW);
    }
    let no = tmp.join("no");
    let to_single = ["convert", s(&back), s(&no), "--to", "single"];
    let same = stderr_of(&to_single);
    assert!(same.contains("has that layout already"), "{same}");
    assert!(same.contains("pyxis rekey"), "{same}");
    for option in ["--no-padding", "--large"] {
        let wrong = [&to_single[..], &[option]].concat();
        assert!(stderr_of(&wrong).contains("only go with"));
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn a_synced_vault_can_be_made_for_4_tib() {
    let tmp = scratch("large");
    let (usual, large, copy) = (tmp.join("usual"), tmp.join("large"), tmp.join("copy"));
    let create = ["create", s(&usual), "--synced", "--no-padding"];
    let out = ok(&[&create[..], &["--strength", "low"]].concat(), PW);
    assert!(out.contains("Limit:      1 TiB"), "{out}");
    let to_large = ["convert", s(&usual), s(&large), "--to", "synced", "--large"];
    let out = ok(&to_large, PW);
    assert!(out.contains("Limit:      4 TiB"), "{out}");
    // A copy for a new master key stays one.
    ok(&["convert", s(&large), s(&copy), "--to", "synced"], PW);
    assert!(ok(&["info", s(&copy)], PW).contains("Limit:      4 TiB"));
    let new = tmp.join("new");
    let create = ["create", s(&new), "--synced", "--large"];
    let out = ok(&[&create[..], &["--strength", "low"]].concat(), PW);
    assert!(out.contains("Limit:      4 TiB"), "{out}");
    let _ = fs::remove_dir_all(&tmp);
}

/// Export must stay in the folder that the user named, and must not take a link
/// that leads nowhere for a free name.
#[cfg(unix)]
#[test]
fn export_does_not_follow_links_in_the_destination() {
    use std::os::unix::fs::symlink;
    let tmp = scratch("export-links");
    let vault = tmp.join("vault");
    let photo = tmp.join("photo.bin");
    fs::write(&photo, b"a photo").unwrap();
    create_container(&vault, None);
    ok(&["add", s(&vault), s(&photo)], PW);
    ok(&["mkdir", s(&vault), "Trip"], PW);
    ok(&["mv", s(&vault), "photo.bin", "Trip/photo.bin"], PW);

    let (dest, outside) = (tmp.join("dest"), tmp.join("outside"));
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, dest.join("Trip")).unwrap();
    let refused = run(&["export", s(&vault), "Trip", s(&dest)], PW);
    assert!(!refused.status.success());
    assert!(fs::read_dir(&outside).unwrap().next().is_none());

    fs::remove_file(dest.join("Trip")).unwrap();
    fs::create_dir(dest.join("Trip")).unwrap();
    symlink(outside.join("new.bin"), dest.join("Trip/photo.bin")).unwrap();
    ok(&["export", s(&vault), "Trip", s(&dest)], PW);
    assert!(fs::read_dir(&outside).unwrap().next().is_none());
    assert_eq!(
        fs::read(dest.join("Trip/photo (2).bin")).unwrap(),
        b"a photo"
    );
    fs::remove_dir_all(&tmp).unwrap();
}

#[test]
fn protect_repairs_the_vault_and_follows_its_changes() {
    let root = scratch("protect");
    let vault = root.join("vault");
    let args = [
        "create",
        s(&vault),
        "--pages",
        "128",
        "--page-size",
        "1024",
        "--strength",
        "low",
    ];
    ok(&args, PW);
    let big: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(root.join("a.bin"), &big).unwrap();
    fs::write(root.join("b.bin"), &big).unwrap();
    ok(&["add", s(&vault), s(&root.join("a.bin"))], PW);
    let out = ok(&["protect", s(&vault)], PW);
    assert!(out.contains("The vault is protected"), "{out}");
    // Added after that.
    ok(&["add", s(&vault), s(&root.join("b.bin"))], PW);
    let good = fs::read(vault.join("vault.pxc")).unwrap();
    let mut bad = good.clone();
    bad[1024 * 2..1024 * 8].fill(0);
    fs::write(vault.join("vault.pxc"), &bad).unwrap();
    fs::remove_file(vault.join("vault.pxh")).unwrap();

    let out = run(&["check", s(&vault)], PW);
    assert!(!out.status.success());
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(text.contains("nothing is lost"), "{text}");
    ok(&["export", s(&vault), "b.bin", s(&root.join("vault"))], PW);
    assert_eq!(fs::read(vault.join("b.bin")).unwrap(), big);
    assert!(fs::read(vault.join("vault.pxc")).unwrap() == bad);

    let out = ok(&["protect", s(&vault)], PW);
    assert!(out.contains("Repaired 6 damaged page(s)"), "{out}");
    assert!(fs::read(vault.join("vault.pxc")).unwrap() == good);
    ok(&["check", s(&vault)], PW);
    ok(&["protect", s(&vault), "--off"], PW);
    assert!(!vault.join("vault.pxr").exists());

    // Already damaged: there is nothing good to protect.
    fs::write(vault.join("vault.pxc"), &bad).unwrap();
    let out = run(&["protect", s(&vault)], PW);
    assert!(!out.status.success() && !vault.join("vault.pxr").exists());
    fs::remove_dir_all(&root).unwrap();
}
