// Fixtures for the pyxis-sysd Rust rules in semgrep/pyxis-os.yaml.
// Standalone, non-compiling Rust that semgrep's parser accepts. Run with
// semgrep/tests/run.sh (it splits the rules by language; see there).

use std::process::Command;

// ---- B1: shells, exec, non-literal programs -------------------------------

fn shell_invocation(program: &str) {
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = std::process::Command::new("/usr/bin/bash");
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = std::process::Command::new("/bin/dash");
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = tokio::process::Command::new("/usr/bin/sh");
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = std::process::Command::new("/usr/bin/zsh");
    // Imported `Command` resolves to std::process::Command.
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = Command::new("bash");
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = std::process::Command::new(program);
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = tokio::process::Command::new(program);
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = std::process::Command::new("/usr/bin/true").arg("-c");
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = std::process::Command::new("/usr/bin/true").args(["-c", "echo hi"]);
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = std::process::Command::new("/usr/bin/true").exec();
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = std::os::unix::process::CommandExt::exec(&mut cmd);
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = nix::unistd::execv("/bin/sh", &[]);
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = nix::unistd::execve("/bin/sh", &[], &[]);
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = nix::unistd::execvp("bash", &[]);
    // ruleid: pyxisos-sysd-no-shell-invocation
    let _ = libc::execve(path, argv, envp);
    // ok: pyxisos-sysd-no-shell-invocation
    let _ = std::process::Command::new("/usr/bin/pyxis-sysd");
    // ok: pyxisos-sysd-no-shell-invocation
    let _ = std::process::Command::new("/usr/bin/true").arg("-o").arg("ro");
    // ok: pyxisos-sysd-no-shell-invocation
    let _ = std::process::Command::new("/usr/bin/true").args(["-o", "ro"]);
}

fn ipc_taint(req: Request, raw: &[u8]) {
    let mut c = std::process::Command::new("/usr/bin/true");
    // ruleid: pyxisos-sysd-ipc-taint-to-command
    c.arg(req.device);
    // ruleid: pyxisos-sysd-ipc-taint-to-command
    c.args([req.directory]);
    let parsed = serde_json::from_slice::<Request>(raw);
    // ruleid: pyxisos-sysd-ipc-taint-to-command
    c.arg(parsed);
    // ok: pyxisos-sysd-ipc-taint-to-command
    c.arg("static-arg");
    let fixed = "sda1";
    // ok: pyxisos-sysd-ipc-taint-to-command
    c.arg(fixed);
}

// ---- B2: socket and file modes, resolved through consts ------------------

// ruleid: pyxisos-sysd-broad-socket-permissions
const SOCKET_MODE: u32 = 0o666;
// ok: pyxisos-sysd-broad-socket-permissions
const SOCKET_MODE_OK: u32 = 0o660;
// ok: pyxisos-sysd-broad-socket-permissions
const DIRECTORY_MODE: u32 = 0o750;
// ruleid: pyxisos-sysd-broad-socket-permissions
const PYXIS_SOCKET_MODE: u32 = 0o600;

fn socket_mode(p: Permissions) {
    // ruleid: pyxisos-sysd-broad-socket-permissions
    let _ = Permissions::from_mode(0o666);
    // ok: pyxisos-sysd-broad-socket-permissions
    let _ = Permissions::from_mode(0o660);
    // The const is resolved: SOCKET_MODE above is 0o666.
    // ruleid: pyxisos-sysd-broad-socket-permissions
    let _ = Permissions::from_mode(SOCKET_MODE);
    // ok: pyxisos-sysd-broad-socket-permissions
    let _ = Permissions::from_mode(SOCKET_MODE_OK);
    // Qualified spellings and a leading zero.
    // ruleid: pyxisos-sysd-broad-socket-permissions
    let _ = fs::Permissions::from_mode(0o0666);
    // ruleid: pyxisos-sysd-broad-socket-permissions
    let _ = std::fs::Permissions::from_mode(0o644);
    // ok: pyxisos-sysd-broad-socket-permissions
    let _ = fs::Permissions::from_mode(0o0750);
    // ruleid: pyxisos-sysd-broad-socket-permissions
    p.set_mode(0o777);
    // ok: pyxisos-sysd-broad-socket-permissions
    p.set_mode(0o640);
    // ruleid: pyxisos-sysd-broad-socket-permissions
    let _ = OpenOptions::new().mode(0o604);
    // ok: pyxisos-sysd-broad-socket-permissions
    let _ = OpenOptions::new().mode(0o600);
}

// ---- B3: mounts ------------------------------------------------------------

fn unsafe_mounts() {
    // ruleid: pyxisos-sysd-unsafe-mount-flags, pyxisos-sysd-no-local-mount
    nix::mount::mount("/dev/sda1", "/mnt", "vfat", MsFlags::MS_NOSUID | MsFlags::MS_NODEV, "ro");
    // No MS_RDONLY: flagged even with the other three flags.
    // ruleid: pyxisos-sysd-unsafe-mount-flags, pyxisos-sysd-no-local-mount
    nix::mount::mount("/dev/sda1", "/mnt", "vfat", MsFlags::MS_NOEXEC | MsFlags::MS_NOSUID | MsFlags::MS_NODEV, "");
    // ruleid: pyxisos-sysd-unsafe-mount-flags, pyxisos-sysd-no-local-mount
    libc::mount(src, tgt, fstype, libc::MS_NOSUID, data);
    // All four flags: not unsafe-mount-flags, but still a local mount.
    // ruleid: pyxisos-sysd-no-local-mount
    mount("/dev/sda1", "/mnt", "vfat", MsFlags::MS_RDONLY | MsFlags::MS_NOEXEC | MsFlags::MS_NOSUID | MsFlags::MS_NODEV, "ro");
    // ruleid: pyxisos-sysd-no-local-mount
    fsmount(1, 0, 0);
    // ruleid: pyxisos-sysd-no-local-mount
    move_mount(1, "", 2, "", 0);
    // ruleid: pyxisos-sysd-no-local-mount
    mount_setattr(1, "", 0, &attr);
    // ruleid: pyxisos-sysd-no-local-mount
    rustix::mount::fsmount(fd, flags, attrs);
    // ruleid: pyxisos-sysd-no-local-mount
    libc::umount2(tgt, libc::MNT_DETACH);
    // ruleid: pyxisos-sysd-no-local-mount
    libc::syscall(libc::SYS_mount_setattr, fd, path, flags, attr, size);
    // ok: pyxisos-sysd-no-local-mount
    systemd.start_transient_mount(unit, timeout);
}

// ruleid: pyxisos-sysd-no-local-mount
use rustix::mount::{fsmount, move_mount};

fn mount_subprocess() {
    // ruleid: pyxisos-sysd-no-mount-subprocess
    let _ = std::process::Command::new("mount");
    // ruleid: pyxisos-sysd-no-mount-subprocess
    let _ = std::process::Command::new("/usr/bin/umount");
    // ruleid: pyxisos-sysd-no-mount-subprocess
    let _ = tokio::process::Command::new("/usr/sbin/mount");
    // ruleid: pyxisos-sysd-no-mount-subprocess
    let _ = Command::new("systemd-mount");
    // ok: pyxisos-sysd-no-mount-subprocess
    let _ = std::process::Command::new("/usr/bin/true");
}

// ---- B4: /dev paths --------------------------------------------------------

fn dev_paths(x: &str) {
    // ruleid: pyxisos-sysd-unvalidated-dev-path
    let _ = Path::new("/dev").join(x);
    // ruleid: pyxisos-sysd-unvalidated-dev-path
    let _ = std::path::Path::new("/dev").join(x);
    // ruleid: pyxisos-sysd-unvalidated-dev-path
    let _ = PathBuf::from("/dev").join(x);
    // ruleid: pyxisos-sysd-unvalidated-dev-path
    let _ = format!("/dev/{x}");
    // ruleid: pyxisos-sysd-unvalidated-dev-path
    let _ = format!("/dev/{}", x);
    // ruleid: pyxisos-sysd-unvalidated-dev-path
    let _ = format!("/dev/disk/by-diskseq/{x}");
    let mut p = PathBuf::from("/dev");
    // ruleid: pyxisos-sysd-unvalidated-dev-path
    p.push(x);
    // ok: pyxisos-sysd-unvalidated-dev-path
    let _ = Path::new("/sys/class").join(x);
    // ok: pyxisos-sysd-unvalidated-dev-path
    let _ = Path::new("/dev/null");
    // ok: pyxisos-sysd-unvalidated-dev-path
    let _ = format!("/run/{x}");
}

// A canonicalize() call in the same function is not an exemption: the old
// pattern-not-inside guard never applied (see the rule comment).
fn dev_paths_canonicalized(x: &str) {
    let _ = std::fs::canonicalize("/dev/sda1");
    // ruleid: pyxisos-sysd-unvalidated-dev-path
    let _ = Path::new("/dev").join(x);
}

// ---- B5: Debug on secret-holding types ------------------------------------

// ruleid: pyxisos-sysd-secret-derive-debug
#[derive(Debug)]
struct Creds { passphrase: String }

// ruleid: pyxisos-sysd-secret-derive-debug
#[derive(Debug)]
struct KeyHolder { key: Vec<u8> }

// ruleid: pyxisos-sysd-secret-derive-debug
#[derive(Debug)]
struct Unsealed { phrase: String }

// ruleid: pyxisos-sysd-secret-derive-debug
#[derive(Clone, Debug)]
struct Opaque { inner: Zeroizing<Vec<u8>> }

// ruleid: pyxisos-sysd-secret-derive-debug
#[derive(Debug)]
struct Wrapped { value: SecretString }

// ruleid: pyxisos-sysd-secret-derive-debug
#[derive(Debug)]
struct Buffer(Zeroizing<Vec<u8>>);

// ruleid: pyxisos-sysd-secret-derive-debug
#[derive(Debug)]
struct Boxed(SecretBox<[u8]>);

// ruleid: pyxisos-sysd-secret-derive-debug
#[derive(Debug)]
enum Material { Token(Zeroizing<String>) }

// ok: pyxisos-sysd-secret-derive-debug
#[derive(Debug)]
struct Plain { name: String, id: u32 }

// ok: pyxisos-sysd-secret-derive-debug
#[derive(Debug)]
struct Pair(u32, String);

// ok: pyxisos-sysd-secret-derive-debug
struct NoDebug { passphrase: Zeroizing<String> }

// ---- B6: secrets in logs, prints, dbg! and format! ------------------------

fn secret_logs(password: &str, Token: &str) {
    // ruleid: pyxisos-sysd-secret-in-logs
    eprintln!("{}", password);
    // ruleid: pyxisos-sysd-secret-in-logs
    println!("{}", password);
    // ruleid: pyxisos-sysd-secret-in-logs
    print!("{}", password);
    // ruleid: pyxisos-sysd-secret-in-logs
    eprint!("{}", password);
    // ruleid: pyxisos-sysd-secret-in-logs
    dbg!(password);
    // ruleid: pyxisos-sysd-secret-in-logs
    let _ = format!("{}", password);
    // ruleid: pyxisos-sysd-secret-in-logs
    let _ = format!("{password}");
    // Case-insensitive, and not only as the first argument.
    // ruleid: pyxisos-sysd-secret-in-logs
    tracing::info!("value: {}", Token);
    // ruleid: pyxisos-sysd-secret-in-logs
    log::warn!("unsealed {}", self.secret);
    // ruleid: pyxisos-sysd-secret-in-logs
    info!("{}", password);
    // ok: pyxisos-sysd-secret-in-logs
    eprintln!("{}", "public");
    // ok: pyxisos-sysd-secret-in-logs
    eprintln!("pyxis-sysd: phrase: not unsealed: {reason}");
    // ok: pyxisos-sysd-secret-in-logs
    let _ = format!("{}", "public");
}
