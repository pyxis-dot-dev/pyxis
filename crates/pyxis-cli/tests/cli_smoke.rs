//! End-to-end smoke tests: runs the real `pyxis` binary, the way a user
//! would, for BOTH algorithms. Passwords go in through `--password-stdin`.
//!
//! Cargo builds the binary before running integration tests and tells us
//! where it is through the `CARGO_BIN_EXE_<name>` environment variable.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_pyxis");

/// Fast container creation flags (64 KiB container, Low Argon2id) so CLI
/// integration tests stay fast without writing 66 MiB dummy containers each.
const FAST_CONTAINER: &[&str] = &["--pages", "16", "--page-size", "4096", "--strength", "low"];

/// Runs the CLI with `stdin_text` piped in and returns its output.
fn run(args: &[&str], stdin_text: &str) -> Output {
    let mut child = Command::new(BIN)
        .arg("--password-stdin")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the CLI binary should start");
    // A command that fails early (bad arguments, a refused option) may exit
    // before reading its input; writing to it then fails with "broken
    // pipe". That's not a test failure: the exit status is checked below.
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
        "{args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Runs a command that must FAIL; returns its stderr.
fn fails(args: &[&str], stdin_text: &str) -> String {
    let out = run(args, stdin_text);
    assert!(!out.status.success(), "{args:?} should have failed");
    String::from_utf8(out.stderr).unwrap()
}

fn err_text(args: &[&str], stdin_text: &str) -> (String, String) {
    let out = run(args, stdin_text);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// A fresh, empty scratch folder for one test.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pyxis-cli-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// The `id` column of the `list` row whose name is `name`.
fn id_of(listing: &str, name: &str) -> String {
    listing
        .lines()
        .find(|l| l.ends_with(name))
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or_else(|| panic!("{name} not in listing:\n{listing}"))
        .to_owned()
}

fn create_fast(vault: &Path, pw: &str) {
    let mut args = vec!["create", s(vault)];
    args.extend_from_slice(FAST_CONTAINER);
    ok(&args, pw);
}

fn smoke(flag: Option<&str>, display_name: &str, id: u8) {
    let tmp = scratch(flag.unwrap_or("default"));
    let vault = tmp.join("vault");
    // 20 000 bytes spans multiple 4 KiB container pages.
    let data: Vec<u8> = (0..20_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let input = tmp.join("photo.bin");
    fs::write(&input, &data).unwrap();

    let mut create = vec!["create", s(&vault)];
    create.extend_from_slice(FAST_CONTAINER);
    if let Some(flag) = flag {
        create.extend(["--algorithm", flag]);
    }
    assert!(ok(&create, "test password one\n").contains(display_name));

    let info = ok(&["info", s(&vault)], "");
    assert!(
        info.contains(&format!("Algorithm:  {display_name} (id {id})")),
        "{info}"
    );
    // Byte 9 of a version-3 header is the algorithm id.
    assert_eq!(fs::read(vault.join("vault.pxh")).unwrap()[9], id);

    ok(&["add", s(&vault), s(&input)], "test password one\n");
    let listing = ok(&["list", s(&vault)], "test password one\n");
    assert!(
        listing.contains(&format!("Algorithm: {display_name}")),
        "{listing}"
    );
    let entry_id = id_of(&listing, "photo.bin");

    let out = tmp.join("out.bin");
    ok(
        &["extract", s(&vault), &entry_id, s(&out)],
        "test password one\n",
    );
    assert_eq!(fs::read(&out).unwrap(), data);

    // Extract must refuse to overwrite an existing file.
    assert!(
        !run(
            &["extract", s(&vault), &entry_id, s(&out)],
            "test password one\n",
        )
        .status
        .success()
    );

    // Wrong password fails without writing anything.
    let bad = run(
        &["extract", s(&vault), &entry_id, s(&tmp.join("bad.bin"))],
        "nope\n",
    );
    assert!(!bad.status.success());
    assert!(!tmp.join("bad.bin").exists());

    // Password change keeps the algorithm and the files.
    ok(
        &["passwd", s(&vault)],
        "test password one\ntest password two\n",
    );
    assert!(ok(&["info", s(&vault)], "").contains(display_name));
    let out2 = tmp.join("out2.bin");
    ok(
        &["extract", s(&vault), &entry_id, s(&out2)],
        "test password two\n",
    );
    assert_eq!(fs::read(&out2).unwrap(), data);

    // Flip one ciphertext byte in the first data page (offset 2 * 4096 + 100):
    // extract refuses and leaves no output file behind.
    let container_file = vault.join("vault.pxc");
    let mut bytes = fs::read(&container_file).unwrap();
    bytes[2 * 4096 + 100] ^= 1;
    fs::write(&container_file, &bytes).unwrap();
    let out3 = tmp.join("out3.bin");
    let tampered = run(
        &["extract", s(&vault), &entry_id, s(&out3)],
        "test password two\n",
    );
    assert!(!tampered.status.success());
    assert!(!out3.exists());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn default_algorithm_is_xchacha_and_explicit_flag_is_accepted() {
    smoke(None, "XChaCha20-Poly1305", 1);

    let tmp = scratch("explicit-xchacha");
    let vault = tmp.join("vault");
    let mut args = vec!["create", s(&vault), "--algorithm", "xchacha20poly1305"];
    args.extend_from_slice(FAST_CONTAINER);
    assert!(ok(&args, "test password one\n").contains("XChaCha20-Poly1305"));
    assert!(ok(&["info", s(&vault)], "").contains("Algorithm:  XChaCha20-Poly1305 (id 1)"));
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn aes_end_to_end() {
    smoke(Some("aes256gcm"), "AES-256-GCM", 2);
}

#[test]
fn unknown_algorithm_is_refused_by_the_cli() {
    let tmp = scratch("unknown");
    let out = run(
        &["create", s(&tmp.join("v")), "--algorithm", "rot13"],
        "test password\n",
    );
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("aes256gcm") && err.contains("xchacha20poly1305"),
        "{err}"
    );
    assert!(!tmp.join("v").exists());
    let _ = fs::remove_dir_all(&tmp);
}

// ---- Rekey ------------------------------------------------------------------

fn rekey_flow(flag: &str) {
    let tmp = scratch(&format!("rekey-{flag}"));
    let vault = tmp.join("vault");
    let pw = "test password\n";
    let mut create = vec!["create", s(&vault), "--algorithm", flag];
    create.extend_from_slice(FAST_CONTAINER);
    ok(&create, pw);
    for (name, len) in [("a.bin", 0usize), ("b.bin", 12_000), ("c.bin", 5)] {
        let f = tmp.join(name);
        fs::write(&f, vec![len as u8; len]).unwrap();
        ok(&["add", s(&vault), s(&f)], pw);
    }
    let old_header = fs::read(vault.join("vault.pxh")).unwrap();
    let listing = ok(&["list", s(&vault)], pw);
    let id = id_of(&listing, "b.bin");

    let out = ok(&["rekey", s(&vault)], pw);
    assert!(out.contains("Rekeyed: 3 file(s)"), "{out}");
    assert_ne!(fs::read(vault.join("vault.pxh")).unwrap(), old_header);
    // Same password, same ids and names, data intact, index up to date.
    assert_eq!(ok(&["list", s(&vault)], pw), listing);
    assert!(ok(&["info", s(&vault), "--check-index"], pw).contains("Files:      3"));
    let x = tmp.join("b-out.bin");
    ok(&["extract", s(&vault), &id, s(&x)], pw);
    assert_eq!(fs::read(&x).unwrap(), vec![12_000usize as u8; 12_000]);

    // Put the OLD header back (an attacker's old copy): same password, but
    // it no longer opens the files.
    fs::write(vault.join("vault.pxh"), &old_header).unwrap();
    let bad = run(&["extract", s(&vault), &id, s(&tmp.join("no.bin"))], pw);
    assert!(!bad.status.success());
    assert!(!tmp.join("no.bin").exists());

    // Wrong password: refused, nothing changed.
    let before = fs::read(vault.join("vault.pxh")).unwrap();
    assert!(
        !run(&["rekey", s(&vault)], "wrong password\n")
            .status
            .success()
    );
    assert_eq!(fs::read(vault.join("vault.pxh")).unwrap(), before);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn rekey_xchacha_and_aes_invalidate_old_header() {
    rekey_flow("xchacha20poly1305");
    rekey_flow("aes256gcm");
}

// ---- Minimum password length ------------------------------------------------

#[test]
fn short_new_passwords_are_refused_without_leaving_anything_behind() {
    let tmp = scratch("short");
    let vault = tmp.join("vault");
    let mut short_create = vec!["create", s(&vault)];
    short_create.extend_from_slice(FAST_CONTAINER);
    let out = run(&short_create, "short\n");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("at least 8 characters"));
    assert!(!vault.exists(), "no empty folder left behind");

    create_fast(&vault, "test password\n");
    assert!(
        !run(&["passwd", s(&vault)], "test password\n1234567\n")
            .status
            .success()
    );
    ok(&["list", s(&vault)], "test password\n"); // unchanged

    let input = tmp.join("in.txt");
    fs::write(&input, "hello").unwrap();
    let enc = tmp.join("in.pxsf");
    assert!(!run(&["encrypt", s(&input), s(&enc)], "\n").status.success());
    assert!(!enc.exists(), "no output left behind");
    let _ = fs::remove_dir_all(&tmp);
}

// ---- Single-file mode -------------------------------------------------------

#[test]
fn single_file_round_trip_in_the_new_format() {
    let tmp = scratch("single");
    let input = tmp.join("in.bin");
    let data: Vec<u8> = (0..150_000u32).map(|i| (i % 253) as u8).collect();
    fs::write(&input, &data).unwrap();
    for (flag, alg_id) in [("xchacha20poly1305", 1u8), ("aes256gcm", 2)] {
        let enc = tmp.join(format!("{flag}.pxsf"));
        ok(
            &["encrypt", s(&input), s(&enc), "--algorithm", flag],
            "test password\n",
        );
        let bytes = fs::read(&enc).unwrap();
        assert_eq!(&bytes[..4], b"PXSF");
        assert_eq!(bytes[4], 1, "format version");
        assert_eq!(bytes[5], alg_id);

        let dec = tmp.join(format!("{flag}.out"));
        let (_, err) = err_text(&["decrypt", s(&enc), s(&dec)], "test password\n");
        assert_eq!(fs::read(&dec).unwrap(), data);
        assert!(!err.contains("headerless single-file layout"));

        let bad = tmp.join(format!("{flag}.bad"));
        let out = run(&["decrypt", s(&enc), s(&bad)], "wrong password\n");
        assert!(!out.status.success());
        assert!(!bad.exists());
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn single_files_from_older_versions_still_decrypt() {
    // A headerless file ([salt][nonce][ciphertext+tag]), built in code from
    // the same building blocks. Short password on purpose: opening never
    // checks the length.
    let tmp = scratch("single-legacy");
    let salt = [3u8; pyxis_core::SALT_LEN];
    let key = pyxis_core::derive_key(b"pw", &salt).unwrap();
    let mut blob = salt.to_vec();
    blob.extend_from_slice(&pyxis_core::encrypt(&key, b"old secret").unwrap());
    let enc = tmp.join("old.bin");
    fs::write(&enc, &blob).unwrap();

    let dec = tmp.join("old.txt");
    let (_, err) = err_text(&["decrypt", s(&enc), s(&dec)], "pw\n");
    assert_eq!(fs::read(&dec).unwrap(), b"old secret");
    assert!(err.contains("headerless single-file layout"), "{err}");
    let _ = fs::remove_dir_all(&tmp);
}

// ---- Export & wipe ----------------------------------------------------------

#[test]
fn export_writes_a_folder_with_its_structure_and_never_overwrites() {
    const PW: &str = "export pw\n";
    let tmp = scratch("export");
    let vault = tmp.join("vault");
    let v = s(&vault);
    create_fast(&vault, PW);
    let src = tmp.join("x.txt");
    fs::write(&src, b"x data").unwrap();
    ok(&["add", v, s(&src)], PW);
    ok(&["mkdir", v, "Docs"], PW);
    ok(&["mv", v, "x.txt", "Docs/sub/"], PW);
    let dest = tmp.join("out");
    fs::create_dir(&dest).unwrap();
    let out = ok(&["export", v, "Docs", s(&dest)], PW);
    assert!(out.contains("Exported 1 file(s)"), "{out}");
    assert_eq!(fs::read(dest.join("Docs/sub/x.txt")).unwrap(), b"x data");
    // Again: the existing file is left alone, a new "x (2).txt" is made.
    ok(&["export", v, "Docs", s(&dest)], PW);
    assert_eq!(
        fs::read(dest.join("Docs/sub/x (2).txt")).unwrap(),
        b"x data"
    );
    // One file: just its own name.
    ok(&["export", v, "Docs/sub/x.txt", s(&dest)], PW);
    assert_eq!(fs::read(dest.join("x.txt")).unwrap(), b"x data");
    let err = fails(&["export", v, "nope", s(&dest)], PW);
    assert!(err.contains("not a file or folder"), "{err}");

    // Exporting into a regular file (not a directory) is refused cleanly.
    let not_a_dir = tmp.join("file-dest");
    fs::write(&not_a_dir, b"keep").unwrap();
    assert!(
        !run(&["export", v, "Docs", s(&not_a_dir)], PW)
            .status
            .success()
    );
    assert_eq!(fs::read(&not_a_dir).unwrap(), b"keep");

    // Extracting a folder entry by id is refused.
    let listing = ok(&["list", v], PW);
    let folder_id = id_of(&listing, "Docs/");
    let folder_out = tmp.join("folder.out");
    assert!(
        !run(&["extract", v, &folder_id, s(&folder_out)], PW)
            .status
            .success()
    );
    assert!(!folder_out.exists());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn add_can_wipe_the_original_after_checking_the_copy() {
    const PW: &str = "wipe test pw\n";
    let tmp = scratch("wipe");
    let vault = tmp.join("vault");
    let v = s(&vault);
    create_fast(&vault, PW);
    let data = b"wipe me after import ".repeat(500);
    let original = tmp.join("secret.bin");
    fs::write(&original, &data).unwrap();

    // With --password-stdin there is no terminal to ask: --yes is required,
    // and without it NOTHING happens (not even the import).
    let err = fails(&["add", v, s(&original), "--wipe-originals"], "");
    assert!(err.contains("--yes"), "{err}");
    assert!(original.is_file());
    assert!(!ok(&["list", v], PW).contains("secret.bin"));
    fails(&["add", v, s(&original), "--yes"], "");

    let out = ok(&["add", v, s(&original), "--wipe-originals", "--yes"], PW);
    assert!(out.contains("Wiped the original"), "{out}");
    assert!(!original.exists(), "the original is gone");
    let left: Vec<_> = fs::read_dir(&tmp)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["vault"]);
    let listing = ok(&["list", v], PW);
    let id = id_of(&listing, "secret.bin");
    let back = tmp.join("back.bin");
    ok(&["extract", v, &id, s(&back)], PW);
    assert_eq!(fs::read(&back).unwrap(), data);

    // Failed add (duplicate name) must NEVER wipe the original.
    let dup = tmp.join("secret.bin");
    fs::write(&dup, b"do not wipe me on failed add").unwrap();
    assert!(
        !run(&["add", v, s(&dup), "--wipe-originals", "--yes"], PW)
            .status
            .success()
    );
    assert_eq!(fs::read(&dup).unwrap(), b"do not wipe me on failed add");

    #[cfg(unix)]
    {
        let linked = tmp.join("linked.bin");
        fs::write(&linked, b"two names").unwrap();
        fs::hard_link(&linked, tmp.join("other-name.bin")).unwrap();
        let err = fails(&["add", v, s(&linked), "--wipe-originals", "--yes"], PW);
        assert!(
            err.contains("NOT deleted") && err.contains("hard link"),
            "{err}"
        );
        assert_eq!(fs::read(&linked).unwrap(), b"two names");
        assert!(ok(&["list", v], PW).contains("linked.bin"));
    }

    // Never anything inside the vault folder (direct or via .. traversal).
    let header = vault.join("vault.pxh");
    let err = fails(&["add", v, s(&header), "--wipe-originals", "--yes"], "");
    assert!(err.contains("inside the vault"), "{err}");
    assert!(header.is_file());
    let dotdot_header = vault.join("..").join("vault").join("vault.pxh");
    let err = fails(
        &["add", v, s(&dotdot_header), "--wipe-originals", "--yes"],
        "",
    );
    assert!(err.contains("inside the vault"), "{err}");
    assert!(header.is_file());

    // Without the flag, add never touches the original.
    let kept = tmp.join("kept.bin");
    fs::write(&kept, b"stay").unwrap();
    ok(&["add", v, s(&kept)], PW);
    assert_eq!(fs::read(&kept).unwrap(), b"stay");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn errors_say_what_happened_and_what_to_do() {
    const PW: &str = "errors test pw\n";
    let tmp = scratch("errors");
    let vault = tmp.join("vault");
    let v = s(&vault);
    create_fast(&vault, PW);

    let err = fails(&["list", v], "wrong password!\n");
    assert!(err.starts_with("Error: Wrong password"), "{err}");
    assert!(err.contains("What to do: Check Caps Lock"), "{err}");
    assert!(err.contains("Details (wrong-password)"), "{err}");

    // Not a vault (no vault.pxh), and an unknown header version.
    let err = fails(&["list", s(&tmp)], PW);
    assert!(
        err.contains("There is no vault here") && err.contains("(not-a-vault)"),
        "{err}"
    );
    let mut header = fs::read(vault.join("vault.pxh")).unwrap();
    let good = header.clone();
    header[4] = 99;
    fs::write(vault.join("vault.pxh"), &header).unwrap();
    let err = fails(&["list", v], PW);
    assert!(
        err.contains("newer version of Pyxis") && err.contains("(unsupported-version)"),
        "{err}"
    );
    header[0] = b'X';
    fs::write(vault.join("vault.pxh"), &header).unwrap();
    assert!(fails(&["list", v], PW).contains("(not-a-vault)"));
    fs::write(vault.join("vault.pxh"), &good).unwrap();

    // Permission denied (Unix; root ignores permissions, so skip then).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let locked = tmp.join("locked");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
        let probe = fs::write(locked.join("probe"), b"x").is_err();
        if probe {
            let err = fails(&["create", s(&locked.join("v"))], PW);
            assert!(
                err.contains("permission denied") && err.contains("(permission-denied)"),
                "{err}"
            );
        }
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn strength_presets_at_create_and_passwd() {
    let tmp = scratch("strength");
    let vault = tmp.join("vault");
    let v = s(&vault);
    let out = run(
        &[
            "create",
            v,
            "--pages",
            "8",
            "--page-size",
            "4096",
            "--strength",
            "low",
        ],
        "strength pw one\n",
    );
    assert!(out.status.success());
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        stdout.contains("Strength:   Low (Argon2id 19 MiB memory, 2 pass(es), 1 lane(s))"),
        "{stdout}"
    );
    assert!(stdout.contains("unlocking takes about"), "{stdout}");
    assert!(
        stderr.contains("Warning: Low makes each password guess cheap"),
        "{stderr}"
    );
    let info = ok(&["info", v], "");
    assert!(
        info.contains("19456 KiB memory, 2 iteration(s)") && info.contains("Strength:   Low"),
        "{info}"
    );

    // passwd can raise strength (Low -> Balanced); without --strength it stays.
    let out = ok(
        &["passwd", v, "--strength", "balanced"],
        "strength pw one\nstrength pw two\n",
    );
    assert!(out.contains("Strength:   Balanced"), "{out}");
    assert!(ok(&["info", v], "").contains("Strength:   Balanced"));
    ok(&["passwd", v], "strength pw two\nstrength pw three\n");
    assert!(ok(&["info", v], "").contains("Strength:   Balanced"));

    // Omitting --strength defaults to Balanced.
    let other = tmp.join("other");
    ok(
        &["create", s(&other), "--pages", "8", "--page-size", "4096"],
        "strength pw one\n",
    );
    assert!(ok(&["info", s(&other)], "").contains("Strength:   Balanced"));

    // Unknown names are refused by the argument parser, with the choices.
    let err = fails(
        &["create", s(&tmp.join("x")), "--strength", "extreme"],
        "strength pw one\n",
    );
    assert!(err.contains("paranoid"), "{err}");
    let _ = fs::remove_dir_all(&tmp);
}
