//! Cross-process checks for `.pyxis.lock`.
//!
//! Unit tests can only see same-process `fs4` behaviour. These spawn this
//! test binary again (with `--exact child_entry`) so a second OS process
//! tries the lock. That also covers process-exit release: `process::exit`
//! skips `Drop`, so if the next process can take the lock, the kernel
//! released it.
//!
//! Verified here on Linux (`flock` via fs4). Windows `LockFileEx` should
//! match (released on process exit, second process blocked) but is not
//! exercised on this machine.

use pyxis_core::store::VaultLock;
use std::env;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const CHILD: &str = "PYXIS_LOCK_CHILD";
const CHILD_DIR: &str = "PYXIS_LOCK_DIR";
const CHILD_HOLD_MS: &str = "PYXIS_LOCK_HOLD_MS";

fn scratch_dir() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = env::temp_dir().join(format!(
        "pyxis-lock-proc-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn child_mode() {
    let cmd = env::var(CHILD).expect("child command");
    let dir = PathBuf::from(env::var(CHILD_DIR).expect("child dir"));
    match cmd.as_str() {
        "hold" => {
            let lock = VaultLock::try_exclusive(&dir)
                .unwrap()
                .expect("child should get the lock");
            println!("LOCKED");
            std::io::stdout().flush().unwrap();
            let ms: u64 = env::var(CHILD_HOLD_MS)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(8_000);
            std::thread::sleep(Duration::from_millis(ms));
            drop(lock);
        }
        "try" => match VaultLock::try_exclusive(&dir) {
            Ok(Some(_)) => {
                println!("GOT");
                std::process::exit(10);
            }
            Ok(None) => {
                println!("BUSY");
                std::process::exit(11);
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(12);
            }
        },
        "exit-without-drop" => {
            let _lock = VaultLock::try_exclusive(&dir)
                .unwrap()
                .expect("child should get the lock");
            println!("LOCKED");
            std::io::stdout().flush().unwrap();
            // Skip Drop (and VaultLock::unlock). The OS must still release
            // the advisory lock when this process disappears.
            std::process::exit(0);
        }
        other => {
            eprintln!("unknown child command {other}");
            std::process::exit(99);
        }
    }
}

fn spawn(cmd: &str, dir: &Path, hold_ms: Option<u64>) -> std::process::Child {
    let exe = env::current_exe().expect("current test binary");
    let mut child = Command::new(exe);
    child
        .env(CHILD, cmd)
        .env(CHILD_DIR, dir)
        .env("RUST_BACKTRACE", "1")
        // Only run child_entry in the spawned process. Without --exact the
        // harness would re-run every test here and spawn more children.
        .args(["child_entry", "--exact", "--nocapture"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(ms) = hold_ms {
        child.env(CHILD_HOLD_MS, ms.to_string());
    }
    child.spawn().unwrap_or_else(|e| panic!("spawn {cmd}: {e}"))
}

fn wait_for_line(child: &mut std::process::Child, want: &str) {
    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let start = Instant::now();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => {
                let stderr = child.stderr.take().map(|s| {
                    let mut buf = String::new();
                    let _ = BufReader::new(s).read_line(&mut buf);
                    buf
                });
                panic!(
                    "child exited before printing {want:?} (waited {:?}); stderr={stderr:?}",
                    start.elapsed()
                );
            }
            Ok(_) if line.trim() == want => return,
            Ok(_) => {
                if start.elapsed() > Duration::from_secs(20) {
                    panic!("timeout waiting for {want:?}, last line {line:?}");
                }
            }
            Err(e) => panic!("reading child stdout: {e}"),
        }
    }
}

/// The harness entry the parent re-spawns. Does nothing in the parent run.
#[test]
fn child_entry() {
    if env::var(CHILD).is_ok() {
        child_mode();
    }
}

#[test]
fn second_process_is_rejected_while_the_first_holds_the_lock() {
    if env::var(CHILD).is_ok() {
        return;
    }
    let dir = scratch_dir();
    let mut holder = spawn("hold", &dir, Some(15_000));
    wait_for_line(&mut holder, "LOCKED");

    let tryer = spawn("try", &dir, None);
    let output = tryer.wait_with_output().expect("tryer finished");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(11),
        "second process should see a busy lock; stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(stdout.contains("BUSY"), "stdout={stdout:?}");

    let _ = holder.kill();
    let _ = holder.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn process_exit_without_drop_releases_the_os_lock() {
    if env::var(CHILD).is_ok() {
        return;
    }
    let dir = scratch_dir();
    let mut child = spawn("exit-without-drop", &dir, None);
    wait_for_line(&mut child, "LOCKED");
    let status = child.wait().expect("child exit");
    assert!(status.success(), "child should exit 0, got {status}");

    let lock = VaultLock::try_exclusive(&dir).expect("open lock file");
    assert!(
        lock.is_some(),
        "the OS should release the advisory lock when the process exits, even without Drop"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn killing_the_holder_releases_the_os_lock() {
    if env::var(CHILD).is_ok() {
        return;
    }
    let dir = scratch_dir();
    let mut holder = spawn("hold", &dir, Some(30_000));
    wait_for_line(&mut holder, "LOCKED");
    holder.kill().expect("kill holder");
    let _ = holder.wait();

    let lock = VaultLock::try_exclusive(&dir).expect("open lock file");
    assert!(
        lock.is_some(),
        "a killed process should not leave the vault locked"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
