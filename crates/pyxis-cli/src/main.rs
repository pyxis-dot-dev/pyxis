mod add_cli;
mod container_cli;
mod merge_cli;
mod repair_cli;

use clap::{Parser, Subcommand, ValueEnum};
use indicatif::{ProgressBar, ProgressStyle};
use pyxis_core::container::MAX_PACK_PAGE_SIZE;
use pyxis_core::kdf::{self, Strength};
use pyxis_core::problem;
use pyxis_core::rekey;
use pyxis_core::single_file::{self, Format};
use pyxis_core::store::{self, from_hex};
use pyxis_core::vault::{self, Algorithm, Layout, VaultKey};
use pyxis_core::{KdfParams, wipe};
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, BufRead, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

// #[derive(Parser)] makes clap generate all the argument parsing
// from this struct, including a free --help screen.
#[derive(Parser)]
#[command(name = "pyxis", about = "An encrypted file vault")]
struct Cli {
    /// Read passwords from standard input, one per line, instead of asking
    /// on the terminal. Meant for scripts and tests: `create` and `passwd`
    /// then read the new password once (no confirmation line).
    #[arg(long, global = true)]
    password_stdin: bool,

    /// Optional keyfile for Keyfile 2FA vaults (hashed with SHA-256 and mixed
    /// into the password KEK via HKDF-SHA256).
    #[arg(long, global = true)]
    keyfile: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

/// The `--algorithm` choices. `ValueEnum` lets clap check the value and list
/// the choices in `--help`. We keep this separate from `vault::Algorithm` so
/// the core library doesn't need to know about clap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum AlgorithmArg {
    /// XChaCha20-Poly1305 (default): fast on every computer.
    #[value(name = "xchacha20poly1305")]
    XChaCha20Poly1305,
    /// AES-256-GCM: fast on computers with AES hardware support.
    #[value(name = "aes256gcm")]
    Aes256Gcm,
}

impl From<AlgorithmArg> for Algorithm {
    fn from(arg: AlgorithmArg) -> Algorithm {
        match arg {
            AlgorithmArg::XChaCha20Poly1305 => Algorithm::XChaCha20Poly1305,
            AlgorithmArg::Aes256Gcm => Algorithm::Aes256Gcm,
        }
    }
}

/// The `--strength` choices: how expensive Argon2 makes each password
/// guess (see pyxis-core kdf.rs). Mirrors `kdf::Strength` so the core
/// library doesn't need to know about clap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum StrengthArg {
    /// 19 MiB, 2 passes: OWASP's minimum. Only for slow phones/old computers.
    Low,
    /// 64 MiB, 3 passes (default): good for almost everyone.
    Balanced,
    /// 256 MiB, 3 passes: 4x the cost per guess; unlocking takes longer.
    High,
    /// 1 GiB, 4 passes: needs 1 GiB free memory on EVERY device that opens it.
    Paranoid,
}

impl From<StrengthArg> for Strength {
    fn from(arg: StrengthArg) -> Strength {
        match arg {
            StrengthArg::Low => Strength::Low,
            StrengthArg::Balanced => Strength::Balanced,
            StrengthArg::High => Strength::High,
            StrengthArg::Paranoid => Strength::Paranoid,
        }
    }
}

/// `convert --to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum LayoutArg {
    /// For a synced folder: many files that never change.
    Synced,
    /// One file of a fixed size.
    Single,
}

// An enum is a type that's one of several variants. Here: one per command.
#[derive(Subcommand)]
enum Command {
    /// Encrypt a single file with a password (no vault)
    Encrypt {
        input: PathBuf,
        output: PathBuf,
        /// Which cipher to use. `decrypt` reads it from the file.
        #[arg(long, value_enum, default_value = "xchacha20poly1305")]
        algorithm: AlgorithmArg,
    },
    /// Decrypt a single file made by `encrypt` (any Pyxis version)
    Decrypt { input: PathBuf, output: PathBuf },
    /// Create a new, empty vault folder
    Create {
        dir: PathBuf,
        /// Which cipher encrypts this vault. It can't be changed later.
        #[arg(long, value_enum, default_value = "xchacha20poly1305")]
        algorithm: AlgorithmArg,
        /// How hard each password guess is (Argon2id memory and passes).
        /// Can be changed later with `passwd --strength`.
        #[arg(long, value_enum, default_value = "balanced")]
        strength: StrengthArg,
        /// How many reserved data pages the container starts with. Capacity
        /// can grow later in fixed size steps (`pyxis grow`, or `--auto-grow`
        /// on a write).
        #[arg(long, default_value = "64")]
        pages: u32,
        /// Size of each page in bytes (default: 1048576, or 65536 with
        /// --synced).
        #[arg(long)]
        page_size: Option<u32>,
        /// For a folder that Syncthing, Dropbox and the like keep in sync:
        /// the vault is many files that never change, so only what is new is
        /// uploaded, and changes from several devices can be merged. Needs
        /// no reserved pages. Older Pyxis versions and pyxisOS can't open it.
        #[arg(long, conflicts_with = "pages")]
        synced: bool,
        /// With --synced: don't pad the vault. It is then smaller, but its
        /// size shows how much is in it.
        #[arg(long, requires = "synced")]
        no_padding: bool,
        /// With --synced: the vault can have 4 TiB instead of 1. Every save
        /// then writes at least 4 MiB instead of 1, and every file takes up
        /// at least 256 KiB. It can't be changed later, only with `convert`.
        #[arg(long, requires = "synced", conflicts_with = "page_size")]
        large: bool,
    },
    /// Copy a vault into a NEW one with another layout: for a synced folder
    /// (see `create --synced`), or with a single file of a fixed size. Same
    /// password, keyfile, files, tags and folders, but a new master key and
    /// no recovery key. The vault itself is not changed.
    Convert {
        dir: PathBuf,
        dest: PathBuf,
        #[arg(long, value_enum)]
        to: LayoutArg,
        /// With `--to synced`: see `create --no-padding`.
        #[arg(long)]
        no_padding: bool,
        /// With `--to synced`: see `create --large`. A copy of a large vault
        /// for a synced folder is always large.
        #[arg(long)]
        large: bool,
    },
    /// Show a vault's settings (algorithm, Argon2 cost, index). No password
    /// needed, unless you add --check-index.
    Info {
        dir: PathBuf,
        /// Also unlock the vault and check whether the index is up to date
        /// (changes nothing).
        #[arg(long)]
        check_index: bool,
    },
    /// Encrypt one or more files or folders into a vault
    Add {
        dir: PathBuf,
        /// One or more files or folders to encrypt into the vault.
        /// Folders are walked recursively (symlinks and special files are
        /// skipped) and keep their folder structure inside the vault.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Put the imported files or folders inside this vault folder
        /// (e.g. "Photos/2026"). Default: the top level of the vault.
        #[arg(long)]
        into: Option<String>,
        /// What to do when a file with the same name is already in the vault.
        #[arg(long, value_enum, default_value = "fail")]
        on_conflict: ConflictArg,
        /// After each file is encrypted, fsynced and checked (decrypted again
        /// and compared), delete the original with a best-effort wipe: one
        /// pass of random bytes, truncate, rename, delete. NOT reliable on
        /// SSDs, copy-on-write or journaling file systems, snapshots,
        /// backups or synced folders; use full-disk encryption for that.
        /// Asks first unless --yes is given.
        #[arg(long)]
        wipe_originals: bool,
        /// Don't ask before wiping (for scripts). Required with
        /// --password-stdin, since there is no terminal to ask on.
        #[arg(long, requires = "wipe_originals")]
        yes: bool,
        /// Container vaults only: if this write would not fit, grow the
        /// reserved file to the smallest size step that covers it, without
        /// asking. The larger file is visible without a password. Without
        /// this flag the command fails and suggests `pyxis grow`.
        #[arg(long)]
        auto_grow: bool,
    },
    /// List the files in a vault
    List {
        dir: PathBuf,
        /// Only files with this tag (ignoring upper/lower case).
        #[arg(long)]
        tag: Option<String>,
    },
    /// Decrypt one file out of a vault, using the id shown by `list`
    Extract {
        dir: PathBuf,
        id: String,
        output: PathBuf,
    },
    /// Decrypt a file or a whole folder (by its vault NAME, as shown by
    /// `list`) into the existing folder DEST, keeping the folder structure
    /// ("Docs" becomes DEST/Docs/...). Names are cleaned so nothing can land
    /// outside DEST, and nothing in DEST is ever overwritten: a taken name
    /// gets " (2)". Unlike `extract`, this never writes to a path you typed
    /// for the file itself.
    Export {
        dir: PathBuf,
        name: String,
        dest: PathBuf,
    },
    /// Change a vault's password (fast: only the lock on the master key
    /// changes; your files are not re-encrypted)
    Passwd {
        dir: PathBuf,
        /// Also change the Argon2 strength (see `create --strength`).
        /// Without it the current settings are kept.
        #[arg(long, value_enum)]
        strength: Option<StrengthArg>,
    },
    /// Give the vault a NEW master key and re-encrypt every file with it, so
    /// an old copy of vault.pxh + an old password can't open the vault's
    /// files any more. Same password. Safe to interrupt.
    Rekey { dir: PathBuf },
    /// Rename or move a file or folder inside the vault. NAMES are vault
    /// names as shown by `list` (e.g. "Trip/day1/a.jpg"), never paths on
    /// your disk. If TO is an existing folder (or ends with "/"), FROM is
    /// moved into it; otherwise FROM gets the name TO.
    Mv {
        dir: PathBuf,
        from: String,
        to: String,
        /// What to do when a name is already taken.
        #[arg(long, value_enum, default_value = "fail")]
        on_conflict: ConflictArg,
        /// Container vaults only: grow automatically if this move would
        /// not fit (see `add --auto-grow`).
        #[arg(long)]
        auto_grow: bool,
    },
    /// Copy a file or folder inside the vault (always re-encrypted into new
    /// entries; plaintext never touches the disk). Same NAME rules as `mv`.
    Cp {
        dir: PathBuf,
        from: String,
        to: String,
        /// What to do when a name is already taken.
        #[arg(long, value_enum, default_value = "fail")]
        on_conflict: ConflictArg,
        /// Container vaults only: grow automatically if this copy would
        /// not fit (see `add --auto-grow`).
        #[arg(long)]
        auto_grow: bool,
    },
    /// Create an empty folder inside the vault
    Mkdir {
        dir: PathBuf,
        folder: String,
        /// Container vaults only: grow automatically if creating the folder
        /// would not fit (see `add --auto-grow`).
        #[arg(long)]
        auto_grow: bool,
    },
    /// Delete a file (or, with -r, a folder and everything in it) from the
    /// vault. There is no undo, unless you use --trash.
    Rm {
        dir: PathBuf,
        name: String,
        /// Needed to delete a folder.
        #[arg(short, long)]
        recursive: bool,
        /// Move it to the trash of the vault instead.
        #[arg(long)]
        trash: bool,
    },
    /// Deleted files that can still be brought back.
    Trash {
        #[command(subcommand)]
        action: TrashAction,
    },
    /// Authenticate a container vault: the header, both
    /// superblock copies, the index and every referenced page. Lists any
    /// entries that do not check out, by name. Changes nothing.
    Check { dir: PathBuf },
    /// Keep repair data next to the vault (vault.pxr, about 7% of its size), so
    /// that Pyxis can repair pages that the disk damages or loses. It is
    /// brought up to date after every change. If there is some already, all of
    /// the vault is checked against it, and damage is repaired.
    /// It is no backup: a lost or broken disk takes both files with it.
    Protect {
        dir: PathBuf,
        /// Delete the repair data.
        #[arg(long)]
        off: bool,
    },
    /// Copy every fully authenticated entry from a container
    /// vault into a NEW container. The source is not changed. The new
    /// container uses the same password (change it afterwards with
    /// `passwd` if you want).
    Recover {
        dir: PathBuf,
        dest: PathBuf,
        /// Also copy a damaged file's authenticated prefix (every included
        /// page must check out; unauthenticated bytes are never written).
        #[arg(long)]
        include_partial: bool,
    },
    /// Grow a container vault's reserved size in fixed
    /// steps (`--to` a size, `--by` a size, or `--to-pages`).
    Grow {
        dir: PathBuf,
        /// Grow so the reserved data capacity is at least this size
        /// (for example `32M` or `128MiB`). Snaps up to a size bucket.
        #[arg(long, conflicts_with_all = ["by", "to_pages"])]
        to: Option<String>,
        /// Grow by about this many bytes of reserved data capacity.
        /// Snaps up to a size bucket.
        #[arg(long, conflicts_with_all = ["to", "to_pages"])]
        by: Option<String>,
        /// Grow so at least this many data pages are reserved, snapping
        /// up to a size bucket.
        #[arg(long, conflicts_with_all = ["to", "by"])]
        to_pages: Option<u32>,
    },
    /// Compact a container vault, rewriting live pages
    /// toward the front and shrinking to the smallest bucket that fits.
    /// In a vault for a synced folder, delete everything it does not need any
    /// more, without waiting a month for devices that have not synced yet.
    Compact {
        dir: PathBuf,
        /// Do not ask first (vaults for a synced folder).
        #[arg(long)]
        yes: bool,
        /// Also delete saved changes that could not be read for a month,
        /// because they are damaged or did not arrive completely. Only if no
        /// device is still uploading them: files can get lost that nobody has
        /// touched (vaults for a synced folder).
        #[arg(long)]
        drop_unread: bool,
    },
    /// Take the changes of another copy of the vault into it. OTHER is the
    /// file a sync app left next to vault.pxc after a conflict ("vault
    /// (conflicted copy).pxc"), or the folder of another copy or another
    /// vault. It is only read, never changed. A file that was changed in
    /// both copies is kept twice: nothing is lost, and you decide later.
    /// Without OTHER, a vault for a synced folder takes in what other devices
    /// saved at the same time.
    /// If the other vault has its own password, `--password-stdin` reads it
    /// from the second line.
    Merge {
        dir: PathBuf,
        other: Option<PathBuf>,
        /// Only show what would happen.
        #[arg(long)]
        dry_run: bool,
        /// Grow automatically if the merged files would not fit (see
        /// `add --auto-grow`).
        #[arg(long)]
        auto_grow: bool,
        /// The keyfile of the other vault, if it has its own.
        #[arg(long)]
        other_keyfile: Option<PathBuf>,
    },
    /// Tags: add, remove, list, rename or delete labels on files. Tags are
    /// stored encrypted in the container index, never in file names.
    Tag {
        #[command(subcommand)]
        action: TagAction,
    },
    /// Keyfile 2FA utilities (generate a random 64-byte keyfile).
    Keyfile {
        #[command(subcommand)]
        action: KeyfileAction,
    },
    /// Printable 256-bit Recovery Key (Header v3 Key Slot Type 2, opt-in):
    /// create/rotate, remove, or perform an emergency password reset.
    Recovery {
        #[command(subcommand)]
        action: RecoveryAction,
    },
}

#[derive(Subcommand)]
pub(crate) enum KeyfileAction {
    /// Generate a fresh 64-byte CSPRNG keyfile at OUTPUT (never overwrites).
    Generate { output: PathBuf },
}

#[derive(Subcommand)]
pub(crate) enum RecoveryAction {
    /// Create (or rotate) a 256-bit Recovery Key slot on the vault.
    Create { dir: PathBuf },
    /// Remove any Recovery Key slot from the vault header.
    Remove { dir: PathBuf },
    /// Emergency password reset using a Recovery Key (resets password and
    /// optionally attaches `--keyfile`, or clears keyfile 2FA if omitted).
    Unlock {
        dir: PathBuf,
        /// Keep the Recovery Key slot active after resetting the password
        /// (off by default: revokes the used Recovery Key).
        #[arg(long)]
        keep_recovery: bool,
    },
}

/// `pyxis trash ...`
#[derive(Subcommand)]
pub(crate) enum TrashAction {
    /// List what is in the trash, the latest first
    List { dir: PathBuf },
    /// Put a file or folder back where it was. If there is another file of
    /// that name now, the restored one gets a number
    Restore {
        dir: PathBuf,
        /// The name it had, as shown by `trash list`
        name: String,
    },
    /// Delete everything in the trash for good. There is no undo.
    Empty { dir: PathBuf },
}

/// `pyxis tag ...`. NAMES are vault names as shown by `list`; a folder
/// stands for every file in it (at the time you run the command).
#[derive(Subcommand)]
pub(crate) enum TagAction {
    /// Add TAG to one or more files or folders
    Add {
        dir: PathBuf,
        tag: String,
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Remove TAG from one or more files or folders
    Remove {
        dir: PathBuf,
        tag: String,
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// List every tag with its number of files, or the tags of NAME
    List { dir: PathBuf, name: Option<String> },
    /// Rename a tag everywhere (renaming onto an existing tag merges them)
    Rename {
        dir: PathBuf,
        from: String,
        to: String,
    },
    /// Delete a tag from every file (the files stay)
    Delete { dir: PathBuf, tag: String },
}

/// `--on-conflict` choices for `mv` and `cp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum ConflictArg {
    /// Change nothing and list the conflicts (default).
    Fail,
    /// Leave the conflicting items where they are.
    Skip,
    /// Delete the existing file and put the new one in its place.
    Replace,
    /// Give the new one a free numbered name: "photo (2).jpg".
    KeepBoth,
}

/// `Box<dyn Error>` means "any kind of error". Using `?` on a Result passes
/// the error up to the caller instead of crashing with a panic.
type CliResult = Result<(), Box<dyn Error>>;

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprint!("{}", error_text(e.as_ref()));
            ExitCode::FAILURE // a non-zero exit code tells the shell it failed
        }
    }
}

/// An error with a short note on what we were doing ("couldn't create
/// out.bin"). Keeps the ORIGINAL error inside (instead of flattening it to
/// text), so `error_text` can still tell "disk full" from "permission
/// denied" and give the right advice.
#[derive(Debug)]
struct Context {
    what: String,
    source: Box<dyn Error>,
}

impl std::fmt::Display for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.what, self.source)
    }
}

impl Error for Context {}

/// Wraps any error with what we were doing. `what` may name a path: on the
/// command line the user typed it, so showing it back is expected.
fn context(what: impl Into<String>, source: impl Into<Box<dyn Error>>) -> Box<dyn Error> {
    Box::new(Context {
        what: what.into(),
        source: source.into(),
    })
}

/// The error as people read it (shared rules in pyxis-core problem.rs):
///
/// ```text
/// Error: The disk is full.
/// What to do: Free some space and try again. Nothing half-written was kept.
/// Details (disk-full): No space left on device (os error 28)
/// ```
///
/// The "Details" line has a stable code in brackets, handy for scripts and
/// bug reports. A separate function so tests can check the text.
fn error_text(e: &(dyn Error + 'static)) -> String {
    let (what, inner) = match e.downcast_ref::<Context>() {
        Some(c) => (Some(c.what.as_str()), c.source.as_ref()),
        None => (None, e),
    };
    let x = problem::explain(inner);
    let mut out = match what {
        Some(what) => format!(
            "Error: {}: {}\n",
            problem::as_sentence(what).trim_end_matches('.'),
            x.message
        ),
        None => format!("Error: {}\n", x.message),
    };
    let hint = match x.problem {
        // The shared advice (lock, unlock, save a copy) is about the app.
        problem::Problem::VaultFileReplaced | problem::Problem::VaultChanged => {
            "Run the command again. It then works on the new version."
        }
        _ => x.hint.as_str(),
    };
    if !hint.is_empty() {
        out.push_str(&format!("What to do: {hint}\n"));
    }
    // The details, unless they only repeat the message.
    let same = x.detail.trim_end_matches('.').to_lowercase()
        == x.message.trim_end_matches('.').to_lowercase();
    if !x.detail.is_empty() && !same {
        out.push_str(&format!("Details ({}): {}\n", x.code(), x.detail));
    }
    out
}

fn run(cli: Cli) -> CliResult {
    let keyfile_digest = match cli.keyfile.as_deref() {
        Some(path) => Some(
            pyxis_core::recovery::keyfile_digest_path(path)
                .map_err(|e| context(format!("couldn't read keyfile {}", path.display()), e))?,
        ),
        None => None,
    };
    let mut pw = Passwords::new(cli.password_stdin, keyfile_digest);
    let pw = &mut pw;
    let changed = repair_cli::changed_vault(&cli.command);
    run_command(pw, cli.command)?;
    match changed {
        Some(dir) => repair_cli::refresh(&dir),
        None => Ok(()),
    }
}

fn run_command(pw: &mut Passwords, command: Command) -> CliResult {
    // `match` runs the branch that matches which variant we got.
    match command {
        Command::Encrypt {
            input,
            output,
            algorithm,
        } => encrypt_file(pw, &input, &output, algorithm.into()),
        Command::Decrypt { input, output } => decrypt_file(pw, &input, &output),
        Command::Create {
            dir,
            algorithm,
            strength,
            pages,
            page_size,
            synced,
            no_padding,
            large,
        } => {
            let layout = if synced {
                Layout::Packs {
                    hide_used: !no_padding,
                }
            } else {
                Layout::SingleFile
            };
            let page_size = page_size.or(large.then_some(MAX_PACK_PAGE_SIZE));
            let (algorithm, strength) = (algorithm.into(), strength.into());
            container_cli::create_container(pw, &dir, algorithm, strength, pages, page_size, layout)
        }
        Command::Convert {
            dir,
            dest,
            to,
            no_padding,
            large,
        } => {
            let layout = match to {
                LayoutArg::Synced => Layout::Packs {
                    hide_used: !no_padding,
                },
                LayoutArg::Single if no_padding || large => {
                    return Err("--no-padding and --large only go with `--to synced`".into());
                }
                LayoutArg::Single => Layout::SingleFile,
            };
            container_cli::convert(pw, &dir, &dest, layout, large)
        }
        Command::Info { dir, check_index } => {
            let header = store::read_header(&dir)?;
            container_cli::show_info(pw, &dir, &header, check_index)
        }
        Command::Add {
            dir,
            paths,
            into,
            on_conflict,
            wipe_originals,
            yes,
            auto_grow,
        } => {
            let into_prefix = add_cli::clean_into_prefix(into.as_deref())?;
            if wipe_originals {
                for p in &paths {
                    if add_cli::path_inside_vault(&dir, p) {
                        return Err(
                            "that file is inside the vault's folder; --wipe-originals would destroy the vault's own files (nothing was done)"
                                .into(),
                        );
                    }
                }
                if !yes {
                    add_cli::confirm_wipe_paths(pw, &paths)?;
                }
            }
            let unlocked = unlock_vault(pw, &dir)?;
            add_cli::add_paths(
                &dir,
                &paths,
                &into_prefix,
                on_conflict,
                wipe_originals,
                auto_grow,
                unlocked,
            )
        }
        Command::List { dir, tag } => {
            let unlocked = unlock_vault(pw, &dir)?;
            container_cli::list(&dir, tag.as_deref(), unlocked)
        }
        Command::Extract { dir, id, output } => {
            let id = from_hex(&id).ok_or("the id must be 32 hex characters (see `list`)")?;
            let unlocked = unlock_vault(pw, &dir)?;
            container_cli::extract(&dir, &id, &output, unlocked)
        }
        Command::Export { dir, name, dest } => {
            let unlocked = unlock_vault(pw, &dir)?;
            container_cli::export(&dir, &name, &dest, unlocked)
        }
        Command::Passwd { dir, strength } => change_password(pw, &dir, strength.map(Into::into)),
        Command::Rekey { dir } => rekey_vault(pw, &dir),
        Command::Mv {
            dir,
            from,
            to,
            on_conflict,
            auto_grow,
        } => {
            let unlocked = unlock_vault(pw, &dir)?;
            container_cli::move_or_copy(&dir, &from, &to, false, on_conflict, auto_grow, unlocked)
        }
        Command::Cp {
            dir,
            from,
            to,
            on_conflict,
            auto_grow,
        } => {
            let unlocked = unlock_vault(pw, &dir)?;
            container_cli::move_or_copy(&dir, &from, &to, true, on_conflict, auto_grow, unlocked)
        }
        Command::Mkdir {
            dir,
            folder,
            auto_grow,
        } => {
            let unlocked = unlock_vault(pw, &dir)?;
            container_cli::mkdir(&dir, &folder, auto_grow, unlocked)
        }
        Command::Check { dir } => container_cli::check(pw, &dir),
        Command::Protect { dir, off } => repair_cli::protect(pw, &dir, off),
        Command::Recover {
            dir,
            dest,
            include_partial,
        } => container_cli::recover(pw, &dir, &dest, include_partial),
        Command::Grow {
            dir,
            to,
            by,
            to_pages,
        } => container_cli::grow(pw, &dir, to.as_deref(), by.as_deref(), to_pages),
        Command::Compact {
            dir,
            yes,
            drop_unread,
        } => container_cli::compact(pw, &dir, yes, drop_unread),
        Command::Merge {
            dir,
            other,
            dry_run,
            auto_grow,
            other_keyfile,
        } => merge_cli::merge(
            pw,
            &dir,
            other.as_deref(),
            dry_run,
            auto_grow,
            other_keyfile.as_deref(),
        ),
        Command::Rm {
            dir,
            name,
            recursive,
            trash,
        } => {
            let unlocked = unlock_vault(pw, &dir)?;
            container_cli::remove(&dir, &name, recursive, trash, unlocked)
        }
        Command::Trash { action } => {
            let dir = match &action {
                TrashAction::List { dir }
                | TrashAction::Restore { dir, .. }
                | TrashAction::Empty { dir } => dir,
            };
            let unlocked = unlock_vault(pw, dir)?;
            container_cli::trash(action, unlocked)
        }
        Command::Tag { action } => {
            let dir = match &action {
                TagAction::Add { dir, .. }
                | TagAction::Remove { dir, .. }
                | TagAction::List { dir, .. }
                | TagAction::Rename { dir, .. }
                | TagAction::Delete { dir, .. } => dir,
            };
            let unlocked = unlock_vault(pw, dir)?;
            container_cli::tag(action, unlocked)
        }
        Command::Keyfile { action } => match action {
            KeyfileAction::Generate { output } => generate_keyfile_cmd(&output),
        },
        Command::Recovery { action } => match action {
            RecoveryAction::Create { dir } => recovery_create(pw, &dir),
            RecoveryAction::Remove { dir } => recovery_remove(pw, &dir),
            RecoveryAction::Unlock { dir, keep_recovery } => {
                recovery_unlock(pw, &dir, keep_recovery)
            }
        },
    }
}

// ---- Single-file mode -----------------------------------------------------
// The format (a "PXSF" header, then the same chunked stream that vault
// entries use) is in pyxis-core/src/single_file.rs and docs/FORMAT.md.

fn encrypt_file(
    pw: &mut Passwords,
    input: &Path,
    output: &Path,
    algorithm: Algorithm,
) -> CliResult {
    let source =
        File::open(input).map_err(|e| context(format!("couldn't read {}", input.display()), e))?;
    let total = source.metadata()?.len();
    let password = pw.read_new()?;
    // Check the password BEFORE creating the output, so a refused password
    // doesn't leave an empty file behind.
    check_new_password(password.as_bytes())?;

    let mut out = BufWriter::new(create_new_file(output)?);
    // The guard unlinks the partial output on any failure or panic
    // unwind; disarmed once the full write is flushed. Created AFTER
    // `create_new_file` so an EEXIST error never deletes a pre-existing file.
    let mut guard = pyxis_core::store::UnlinkOnDrop::new(output);
    let bar = progress_bar(total, "Encrypting");
    let mut source = bar.wrap_read(source);
    let result = single_file::encrypt(
        password.as_bytes(),
        algorithm,
        KdfParams::DEFAULT,
        &mut source,
        &mut out,
    )
    .and_then(|()| out.flush().map_err(Into::into));
    bar.finish_and_clear();
    drop(out);
    match result {
        Ok(()) => guard.disarm(),
        Err(e) => {
            drop(guard);
            return Err(e.into());
        }
    }
    println!(
        "Encrypted {} -> {} ({algorithm})",
        input.display(),
        output.display()
    );
    Ok(())
}

fn decrypt_file(pw: &mut Passwords, input: &Path, output: &Path) -> CliResult {
    let password = pw.read("Password: ")?;
    // `decrypt_file` tries the prefixed format first and falls back to the
    // headerless layout, and removes the output again if anything fails, so no partial
    // plaintext is left behind. Wrong password and damage give one message.
    let format = single_file::decrypt_file(password.as_bytes(), input, output)?;
    println!("Decrypted {} -> {}", input.display(), output.display());
    if format == Format::Legacy {
        eprintln!(
            "Note: this file uses the headerless single-file layout (no format version or \
             stored Argon2 settings). Encrypting it again stores it in the current format."
        );
    }
    Ok(())
}

/// The same rule everywhere a NEW password is chosen (create, passwd,
/// encrypt). Existing vaults and files with shorter passwords still open.
fn check_new_password(password: &[u8]) -> CliResult {
    if pyxis_core::new_password_ok(password) {
        Ok(())
    } else {
        Err(vault::VaultError::PasswordTooShort.into())
    }
}

// ---- Vault mode ------------------------------------------------------------

/// "64 MiB memory, 3 passes, 1 lane": the real Argon2id numbers.
fn describe_kdf(kdf: &KdfParams) -> String {
    format!(
        "Argon2id {} MiB memory, {} pass(es), {} lane(s)",
        kdf.mem_kib / 1024,
        kdf.iterations,
        kdf.parallelism
    )
}

/// Prints the preset's own warning (Low, Paranoid) and a memory warning if
/// this computer has little free memory for it (stderr: scripts reading
/// stdout aren't affected).
fn warn_about_strength(strength: Strength) {
    if let Some(w) = strength.warning() {
        eprintln!("Warning: {w}");
    }
    if let Some(w) = kdf::memory_warning(&strength.params(), kdf::available_memory_kib()) {
        eprintln!("Warning: {w}");
    }
}

/// Is `file` inside `dir`? Compared on the real (canonical) folders, so
/// "..", symlinked parents or another spelling don't hide it. If we can't
/// tell, the answer is yes (= refuse).
fn inside_folder(dir: &Path, file: &Path) -> bool {
    let parent = match file.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match (fs::canonicalize(dir), fs::canonicalize(parent)) {
        (Ok(dir), Ok(parent)) => parent.starts_with(dir),
        _ => true,
    }
}

/// "Delete the original?" on the terminal. Scripts (`--password-stdin`)
/// must pass `--yes` instead: standard input carries the password there,
/// and a yes/no mixed into the same stream is too easy to get wrong.
fn confirm_wipe(pw: &Passwords, file: &Path) -> CliResult {
    let text = format!(
        "After adding it, {} will be overwritten and deleted (best-effort wipe).\n{}",
        file.display(),
        wipe::LIMITS_WARNING
    );
    confirm(pw, "--wipe-originals", &text)
}

/// Shows `text` and lets the user type "yes". `what` is what needs `--yes` if
/// nobody can be asked.
fn confirm(pw: &Passwords, what: &str, text: &str) -> CliResult {
    if pw.from_stdin {
        return Err(format!("{what} with --password-stdin needs --yes (nothing was done)").into());
    }
    eprintln!("{text}");
    eprint!("Type \"yes\" to continue: ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    if answer.trim() != "yes" {
        return Err("not confirmed; nothing was done".into());
    }
    Ok(())
}

fn change_password(pw: &mut Passwords, dir: &Path, strength: Option<Strength>) -> CliResult {
    let (_lock, header) = store::open_exclusive(dir)?;
    if let Some(s) = strength {
        warn_about_strength(s);
    }

    let old = pw.read("Current password: ")?;
    let new = pw.read_new()?;
    check_new_password(new.as_bytes())?;
    let kf = pw.keyfile_digest();
    // The Argon2 settings only protect the wrapped master key in vault.pxh,
    // which a password change rewrites anyway: changing them here is free.
    let new_header = vault::change_password_with_keyfile(
        &header,
        old.as_bytes(),
        kf,
        new.as_bytes(),
        kf,
        strength.map(Strength::params),
    )?;

    store::replace_header(dir, &header, &new_header)?;
    println!(
        "Password changed. The vault now opens with the new password. \
         (Only the small header file was rewritten; no files were re-encrypted.)"
    );
    if let Some(s) = strength {
        println!(
            "Strength:   {} ({})",
            s.label(),
            describe_kdf(&new_header.kdf()?)
        );
    }
    // Honest hint, in plain words: the password is only the lock on the
    // master key, and the key itself didn't change (that's why it was fast).
    eprintln!(
        "Note: your files are encrypted with the vault's master key; the password only \
         locks that key. Copies of vault.pxh made before this change (backups, sync \
         history) still open with the old password, as expected. If your old password \
         may have been exposed, {}: that makes a new master \
         key, so an old vault.pxh + old password can't open the vault's files any more.",
        new_key_advice(dir, &header)
    );
    Ok(())
}

/// How to give this vault a new master key.
fn new_key_advice(dir: &Path, header: &vault::Header) -> String {
    let dir = dir.display();
    match header.container().layout {
        Layout::SingleFile => format!("run `pyxis rekey {dir}`"),
        Layout::Packs { .. } => format!(
            "copy it into a new vault with `pyxis convert {dir} <new-folder> --to synced` and \
             delete the old one"
        ),
    }
}

fn rekey_vault(pw: &mut Passwords, dir: &Path) -> CliResult {
    let password = pw.read("Password: ")?;
    let started = std::time::Instant::now();
    // The bar is made once we know the total (the first progress call).
    let mut bar: Option<ProgressBar> = None;
    let lock = store::VaultLock::try_exclusive(dir)?.ok_or(rekey::RekeyError::Busy)?;
    let opts = rekey::RekeyOptions {
        keyfile_digest: pw.keyfile_digest().map(|d| Zeroizing::new(*d)),
        ..rekey::RekeyOptions::default()
    };
    struct CliRekeyObserver<'a>(&'a mut Option<ProgressBar>);
    impl rekey::RekeyObserver for CliRekeyObserver<'_> {
        fn progress(&mut self, done: u64, total: u64) {
            self.0
                .get_or_insert_with(|| progress_bar(total, "Re-encrypting"))
                .set_position(done);
        }
    }
    let result = rekey::rekey_with_held_options(
        &lock,
        dir,
        password.as_bytes(),
        &opts,
        &mut CliRekeyObserver(&mut bar),
    );
    if let Some(bar) = bar {
        bar.finish_and_clear();
    }
    // On an error before the switch-over, rekey already put everything back
    // the way it was; the message says what went wrong.
    let report = result.map_err(|e| context("rekey failed, the vault was not changed", e))?;
    println!(
        "Rekeyed: {} file(s) re-encrypted with a new master key in {:.2} s. Same password.",
        report.reencrypted,
        started.elapsed().as_secs_f64()
    );
    println!(
        "An old vault.pxh + old password can no longer open the files in the vault, or \
         anything you add later. Copies made before now (backups, sync history) still \
         open with the old password, but only for the files that were in them."
    );
    Ok(())
}

// ---- Helpers ---------------------------------------------------------------

/// An unlocked vault plus the exclusive lock, which must stay alive for
/// the rest of the command so a second process cannot write at the same time.
struct Unlocked {
    key: VaultKey,
    _lock: store::VaultLock,
    header: vault::Header,
}

fn generate_keyfile_cmd(output: &Path) -> CliResult {
    let bytes = pyxis_core::recovery::generate_keyfile_bytes();
    // create_new_file creates the keyfile 0o600 atomically in the open(2)
    // call on Unix — no open→chmod window in which another account could
    // read it.
    let mut out = create_new_file(output)?;
    out.write_all(&*bytes)?;
    out.sync_all()?;
    println!(
        "Generated 64-byte random keyfile at {}. Keep a backup in a safe place (e.g. USB drive).",
        output.display()
    );
    Ok(())
}

fn recovery_create(pw: &mut Passwords, dir: &Path) -> CliResult {
    let unlocked = unlock_vault(pw, dir)?;
    let (new_header, rec_key) = vault::add_recovery_slot(&unlocked.header, &unlocked.key)?;
    store::replace_header(dir, &unlocked.header, &new_header)?;
    let formatted = rec_key.to_formatted();
    println!("{}", *formatted);
    eprintln!(
        "Warning: shown ONCE only. Write or print this recovery key and store it physically \
         (safe / deposit box). Never store it inside or next to the vault. A new master key \
         revokes it: {}.",
        new_key_advice(dir, &unlocked.header)
    );
    Ok(())
}

fn recovery_remove(pw: &mut Passwords, dir: &Path) -> CliResult {
    let unlocked = unlock_vault(pw, dir)?;
    if !unlocked.header.has_recovery_key() {
        println!("This vault does not have a recovery key enabled.");
        return Ok(());
    }
    let new_header = vault::remove_recovery_slot(&unlocked.header, &unlocked.key)?;
    store::replace_header(dir, &unlocked.header, &new_header)?;
    println!(
        "Recovery key removed from vault.pxh. If an older copy of that file may exist, {}.",
        new_key_advice(dir, &unlocked.header)
    );
    Ok(())
}

fn recovery_unlock(pw: &mut Passwords, dir: &Path, keep_recovery: bool) -> CliResult {
    let (_lock, header) = store::open_exclusive(dir)?;
    let rec_str = pw.read("Recovery key: ")?;
    let rec_key = pyxis_core::recovery::RecoveryKey::parse(&rec_str)
        .map_err(|_| vault::VaultError::InvalidRecoveryKey)?;
    let new_password = pw.read_new()?;
    check_new_password(new_password.as_bytes())?;
    let (new_header, _key) = vault::reset_password_with_recovery_key(
        &header,
        &rec_key,
        new_password.as_bytes(),
        pw.keyfile_digest(),
        None,
        keep_recovery,
    )?;
    store::replace_header(dir, &header, &new_header)?;
    println!(
        "Password reset using recovery key. Recovery key is now {}.",
        if keep_recovery {
            "still active"
        } else {
            "revoked"
        }
    );
    Ok(())
}

/// Reads the header and asks for the password. Argon2 runs exactly once here;
/// everything after this uses the master key, which is fast. The returned
/// `VaultKey` also knows the vault's algorithm, so every later call picks the
/// right cipher automatically. The lock is held until `Unlocked` is dropped.
fn unlock_vault(pw: &mut Passwords, dir: &Path) -> Result<Unlocked, Box<dyn Error>> {
    // Refuse while another program (or an open app session) holds the vault
    // lock. `pyxis info` uses read_header instead, so it never writes and
    // never waits on the lock.
    let (lock, header) = store::open_exclusive(dir)?;
    let password = pw.read("Password: ")?;
    let key = vault::unlock_with_keyfile(&header, password.as_bytes(), pw.keyfile_digest())?;
    Ok(Unlocked {
        key,
        _lock: lock,
        header,
    })
}

/// Where passwords come from: the terminal (normal use), or standard input
/// with `--password-stdin` (scripts and tests).
///
/// Why not an environment variable or a `--password` argument? Both are easy
/// for other programs to see (`ps`, `/proc/<pid>/environ`, shell history).
/// A pipe is only readable by this process.
struct Passwords {
    from_stdin: bool,
    keyfile_digest: Option<Zeroizing<[u8; 32]>>,
}

impl Passwords {
    fn new(from_stdin: bool, keyfile_digest: Option<Zeroizing<[u8; 32]>>) -> Self {
        Passwords {
            from_stdin,
            keyfile_digest,
        }
    }

    fn keyfile_digest(&self) -> Option<&[u8; 32]> {
        self.keyfile_digest.as_deref()
    }

    /// Asks for a password without echoing it, and wipes it from memory
    /// when dropped.
    fn read(&mut self, prompt: &str) -> Result<Zeroizing<String>, Box<dyn Error>> {
        if !self.from_stdin {
            return Ok(Zeroizing::new(rpassword::prompt_password(prompt)?));
        }
        // One line per password. Rust's stdin is buffered and shared, so
        // the next call continues on the next line.
        let mut line = Zeroizing::new(String::new());
        if io::stdin().lock().read_line(&mut line)? == 0 {
            return Err("expected a password on standard input".into());
        }
        // Strip the line ending ("\n" or "\r\n") but nothing else: spaces
        // can be part of a password.
        let len = line.trim_end_matches(['\n', '\r']).len();
        line.truncate(len);
        Ok(line)
    }

    /// Asks twice on a terminal, so a typo can't lock you out of your own
    /// data. (A script piping the password in doesn't make typos.)
    fn read_new(&mut self) -> Result<Zeroizing<String>, Box<dyn Error>> {
        let password = self.read("New password: ")?;
        if self.from_stdin {
            return Ok(password);
        }
        let confirm = self.read("Confirm password: ")?;
        if *password != *confirm {
            return Err("passwords don't match".into());
        }
        Ok(password)
    }
}

/// Builds a progress bar for `total` bytes. It draws on stderr, and indicatif
/// hides it automatically when stderr isn't a terminal (for example when output
/// is piped), so scripts and tests aren't affected.
fn progress_bar(total: u64, label: &'static str) -> ProgressBar {
    let bar = ProgressBar::new(total);
    // A rejected template is a programming bug caught on the first run;
    // never crash a long encryption over cosmetics: fall back to the
    // default style instead of panicking.
    let style = ProgressStyle::with_template(
        "{prefix} [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})",
    )
    .unwrap_or_else(|_| ProgressStyle::default_bar())
    .progress_chars("=> ");
    bar.set_style(style);
    bar.set_prefix(label);
    bar
}

/// Like `store::create_new_file`, but with a friendlier error message.
fn create_new_file(path: &Path) -> Result<File, Box<dyn Error>> {
    store::create_new_file(path)
        .map_err(|e| context(format!("couldn't create {}", path.display()), e))
}
