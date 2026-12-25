//! Integration tests for `pyxis encrypt` and `pyxis decrypt` single-file mode.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_pyxis");

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("pyxis-cli-encrypt-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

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

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn encrypt_refuses_existing_output_without_deleting_it() {
    let tmp = ScratchDir::new("eexist");
    let input = tmp.path().join("input.bin");
    let existing = tmp.path().join("existing.pxf");
    let input_bytes = b"important plaintext data";
    let existing_bytes = b"do not delete or overwrite this pre-existing file";
    fs::write(&input, input_bytes).unwrap();
    fs::write(&existing, existing_bytes).unwrap();

    // Case 1: `pyxis encrypt a existing_b` must fail and preserve `existing_b`.
    let out = run(
        &["encrypt", s(&input), s(&existing)],
        "test-passphrase-123\n",
    );
    assert!(
        !out.status.success(),
        "encrypt onto existing output must exit non-zero"
    );
    assert!(
        existing.exists(),
        "pre-existing output must NOT be deleted on EEXIST"
    );
    assert_eq!(fs::read(&existing).unwrap(), existing_bytes);
    assert_eq!(fs::read(&input).unwrap(), input_bytes);

    // Case 2: `pyxis encrypt f f` (same path for input and output) must fail
    // and preserve `f` untouched.
    let out = run(&["encrypt", s(&input), s(&input)], "test-passphrase-123\n");
    assert!(
        !out.status.success(),
        "encrypt in-place (`encrypt f f`) must exit non-zero"
    );
    assert!(
        input.exists(),
        "input file must NOT be deleted when output == input"
    );
    assert_eq!(fs::read(&input).unwrap(), input_bytes);
}

#[test]
fn encrypt_decrypt_roundtrip_and_cleans_up_partial_output_on_error() {
    let tmp = ScratchDir::new("roundtrip");
    let plain = tmp.path().join("secret.bin");
    let payload: Vec<u8> = (0..10_000u32).map(|i| (i * 13 % 251) as u8).collect();
    fs::write(&plain, &payload).unwrap();

    for alg in ["xchacha20poly1305", "aes256gcm"] {
        let enc = tmp.path().join(format!("secret-{alg}.pxf"));
        let dec = tmp.path().join(format!("restored-{alg}.bin"));

        let out = run(
            &["encrypt", "--algorithm", alg, s(&plain), s(&enc)],
            "roundtrip-password!\n",
        );
        assert!(
            out.status.success(),
            "encrypt ({alg}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_ne!(fs::read(&enc).unwrap(), payload);

        let out = run(&["decrypt", s(&enc), s(&dec)], "roundtrip-password!\n");
        assert!(
            out.status.success(),
            "decrypt ({alg}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read(&dec).unwrap(), payload);

        // Wrong password must fail and must not leave a partial output file behind.
        let bad_dec = tmp.path().join(format!("bad-{alg}.bin"));
        let out = run(&["decrypt", s(&enc), s(&bad_dec)], "wrong-password-999\n");
        assert!(!out.status.success());
        assert!(
            !bad_dec.exists(),
            "failed decrypt must remove partial output"
        );
    }

    // Passing a directory as input triggers a mid-stream read error on Unix
    // (after `create_new_file` succeeds) and an open error on Windows; in both
    // cases no partial output file may remain on disk.
    let dir_input = tmp.path().join("a-dir");
    fs::create_dir(&dir_input).unwrap();
    let partial_out = tmp.path().join("partial.pxf");
    let out = run(
        &["encrypt", s(&dir_input), s(&partial_out)],
        "roundtrip-password!\n",
    );
    assert!(!out.status.success());
    assert!(
        !partial_out.exists(),
        "failed encrypt must unlink any partial output"
    );
}
