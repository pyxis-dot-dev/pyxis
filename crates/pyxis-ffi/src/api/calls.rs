//! What each call from the app does, tried out.
//!
//! [`CALLS`] has every call of the bridge, with a label. A call without one
//! fails the tests here, and so does one that does not do what its label says:
//!
//! - no call changes a vault that can only be viewed, and one that is there to
//!   change it is refused (Vault Law 20);
//! - in a vault that another app has and lets Pyxis change, the same calls
//!   change it as in any other, except for those labelled `Local`;
//! - in any other vault, only calls labelled so change it, and they do;
//! - nothing decrypted is saved on pyxisOS or on a TV;
//! - only calls labelled so are operations, which run one at a time and have a
//!   Cancel.

use super::*;
use crate::dto::{FfiArchiveFormat, FfiCompressionLevel, FfiConflictMode, FfiOpKind};
use Label::{Changes, Exports, Local, Long, Previews, Reads, Remote, Selected, Synced, Untried};
use pyxis_core::container::Container;
use pyxis_core::store::{self, LOCK_FILE};
use pyxis_core::vault::{self, Algorithm};
use pyxis_disc::testkit::IsoBuilder;
use pyxis_service::platform::ANDROID_TV;
use pyxis_service::providers::{
    FilePickerProvider, HostProviders, PickedEntry, PickedTreeInfo, ShareProvider,
    StaticPathsProvider,
};
use pyxis_service::tree::{DIR_MIME, DocChild, FLAG_DIR_SUPPORTS_CREATE};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use tempfile::TempDir;

const PASSWORD: &str = "calls-test-pass";
const PAGE: u32 = 4096;

// ---- The calls -------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Label {
    /// Leaves the vault as it is. It may change anything else: the settings,
    /// what is open, or another folder.
    Reads,
    /// Saves something in the vault.
    Changes,
    /// Keeps a preview in the vault if that is possible, and is not refused if
    /// it is not.
    Previews,
    /// Leaves the vault as it is, and saves decrypted files outside it.
    Exports,
    /// Is an operation: see `pyxis_service::operation`. What is one only for a
    /// vault in another app, such as `unlock`, is not labelled.
    Long,
    /// Is refused for any vault in another app: it writes a new `vault.pxh`,
    /// needs all of the vault, or makes no sense there.
    Local,

    // How it is tried:
    /// In a vault for a synced folder. Otherwise in one with a single file.
    Synced,
    /// In a vault that another app has.
    Remote,
    /// It is not for the open vault but for the selected one, which can be
    /// another one, and which this device may well be able to change.
    Selected,
    /// It fails here, because it needs a phone, a server or libmpv.
    Untried,
}

struct Call {
    name: &'static str,
    labels: &'static [Label],
    /// Comes before the call itself.
    prepare: fn(&World),
    run: fn(&World) -> Result<(), String>,
}

impl Call {
    fn is(&self, label: Label) -> bool {
        self.labels.contains(&label)
    }
}

/// `[labels] name(arguments) after preparation;`
macro_rules! calls {
    ($w:ident => $([$($label:ident)+] $name:ident($($arg:expr),* $(,)?) $(after $prepare:expr)?;)+) => {
        const CALLS: &[Call] = &[$(Call {
            name: stringify!($name),
            labels: &[$($label),+],
            prepare: |$w| {
                let _ = $w;
                $(let _ = $prepare;)?
            },
            run: |$w| $w.app.$name($($arg),*).outcome(),
        }),+];
    };
}

/// These can't be tried: Flutter has to be there, or it is no method.
const NOT_IN_CALLS: [&str; 3] = ["subscribe_events", "create_app", "kdf_presets"];

calls! { w =>
    // Lifecycle & diagnostics
    [Reads] on_app_paused();
    [Reads] on_app_resumed();
    [Reads] on_window_hidden();
    [Reads] on_drag_drop("drop".into(), vec![w.outside("new.txt")]);
    [Reads] record_watchdog_probe(1);
    [Reads] diag_ping();
    [Reads] shutdown();
    [Reads Untried] attach_mpv_stream_protocol(0, 0);

    // Platform, folders & vaults
    [Reads] platform_info();
    [Reads] pick_folder();
    [Reads] pick_vault() after w.picks("Photos/vault.pxh");
    [Reads] select_folder_path(w.outside("empty"));
    [Reads] list_vaults();
    [Reads] open_known_vault(w.selected());
    [Reads] add_existing_vault() after w.picks("Other copy/vault.pxh");
    [Reads] add_vault_path(w.outside("Other copy"));
    [Reads] forget_vault(w.selected()) after w.app.lock();
    [Reads] forget_all_vaults() after w.app.lock();
    [Reads] locate_vault(w.selected()) after w.picks("Other copy/vault.pxh");
    [Reads] pin_vault(w.selected(), true);
    [Reads] set_vault_label(w.selected(), "Mine".into());
    [Changes Selected Long Local] delete_vault(w.selected(), "Photos".into()) after w.app.lock();
    [Reads] list_lock_enable("list-test-pass".into());
    [Reads] list_lock_unlock("list-test-pass".into()) after {
        w.app.list_lock_enable("list-test-pass".into()).ok();
        w.app.list_lock_now()
    };
    [Reads] list_lock_now();
    [Reads] list_lock_change_password("list-test-pass".into(), "list-new-pass".into())
        after w.app.list_lock_enable("list-test-pass".into());
    [Reads] list_lock_disable();
    [Reads] list_lock_reset();
    [Reads] list_lock_set_with_vault(true);
    [Reads Untried] list_quick_status();
    [Reads Untried] list_quick_enable("list-test-pass".into());
    [Reads Untried] list_quick_unlock();
    [Reads Untried] list_quick_disable();
    [Reads Remote Long] pick_remote_vault();
    [Reads Remote Long] refresh_remote();
    [Reads Remote] remote_details();
    [Reads Remote] clear_remote_cache();
    [Reads] set_remote_cache_limit(Some(0));
    [Reads] remote_cached_bytes();
    [Reads] clear_all_remote_caches();
    [Reads Untried] direct_remote_list();
    [Reads Long Untried] direct_remote_test(w.profile(), Some("x".into()));
    [Reads Untried] direct_remote_save(w.profile(), Some("x".into()));
    [Reads Untried] direct_remote_delete("none".into());
    [Reads Untried] direct_remote_set_credential_mode("none".into(), "ask_every_time".into(), None);
    [Reads Untried] direct_remote_set_pinned("none".into(), true);
    [Reads Long Untried] direct_remote_select("none".into(), None);
    [Reads Untried] direct_remote_generate_ssh_key("none".into());
    [Reads Untried] direct_remote_stage_ssh_key_file("none".into(), w.outside("new.txt"), None);
    [Reads] direct_remote_discard_staged_credential("none".into());
    [Reads] interrupt_remote();
    [Reads Untried] move_vault("Photos".into());
    [Reads Untried] mobile_choose_vault("Other".into(), true, None);

    // Auth & session
    [Reads Long] create_vault(PASSWORD.into(), None, Some("low".into()), Some(PAGE), Some(64))
        after w.app.select_folder_path(w.outside("empty"));
    [Reads Long] create_synced_vault(PASSWORD.into(), None, Some("low".into()), false, false)
        after w.app.select_folder_path(w.outside("empty"));
    // In a vault for a synced folder, it also merges what other devices saved.
    [Reads] unlock(PASSWORD.into()) after w.selects_again();
    [Reads] unlock_readonly(PASSWORD.into()) after w.selects_again();
    [Reads] verify_password_readonly(PASSWORD.into()) after w.selects_again();
    [Reads] unlock_verified(w.selected()) after {
        w.selects_again();
        w.app.verify_password_readonly(PASSWORD.into())
    };
    [Reads] forget_verified();
    [Reads] lock();
    [Reads] cancel_operation();
    [Reads] is_operation_running();
    [Reads] vault_info();
    [Reads] list_entries();

    // Media
    [Previews] get_thumbnail(w.id("pic.png"));
    [Reads] get_image(w.id("pic.png"));
    [Reads] video_problem(w.id("clip.mp4"));
    [Changes] save_video_thumb(w.id("clip.mp4"), PNG.into());
    [Previews] save_picture_thumb(w.id("pic.png"), PNG.into());
    [Previews] generate_video_thumb(w.id("clip.mp4"));

    // Import, share inbox & export
    [Changes Long] add_files(String::new(), None, None);
    [Changes Long] add_folder(String::new(), None, None) after w.picks("folder");
    [Changes Long] import_dropped(String::new(), None, None) after w.drops("new.txt");
    [Changes Long Local] confirm_container_grow(w.token()) after {
        w.drops("large.bin");
        let result = w.app.import_dropped(String::new(), None, None);
        w.keep_token(result.ok().and_then(|r| r.pending_grow).map(|p| p.token));
    };
    [Changes Long Local] empty_trash_and_import(w.token()) after {
        let _ = w.app.fm_trash(w.item("note.txt"));
        w.drops("large.bin");
        let result = w.app.import_dropped(String::new(), None, None);
        w.keep_token(result.ok().and_then(|r| r.pending_grow).map(|p| p.token));
    };
    [Changes Long] confirm_import(w.token(), true, None) after {
        w.drops("new.txt");
        let result = w.app.import_dropped(String::new(), Some(true), None);
        w.keep_token(result.ok().and_then(|r| r.pending).map(|p| p.token));
    };
    [Reads] discard_import("none".into());
    [Reads] shared_waiting();
    [Changes Long] import_shared(String::new(), None);
    [Reads] discard_shared();
    [Exports Long] export_entry(w.id("note.txt"));
    [Exports Long Untried] save_to_device(w.item("note.txt"));

    // File manager & tags
    [Reads] fm_check(w.rename("note.txt", "new name.txt"));
    [Changes] fm_apply(w.rename("note.txt", "new name.txt"), None);
    [Changes] fm_undo(vec![FfiUndoItem { id: w.id("note.txt"), name: "old name.txt".into() }]);
    [Changes] fm_mkdir("New".into());
    [Changes] fm_delete(w.item("note.txt"));
    [Changes] fm_trash(w.item("note.txt"));
    [Reads] trash_list();
    [Changes] trash_restore(vec![w.id("note.txt")]) after w.app.fm_trash(w.item("note.txt"));
    [Changes] trash_delete(vec![w.id("note.txt")]) after w.app.fm_trash(w.item("note.txt"));
    [Exports Long] fm_export(w.item("note.txt")) after w.picks("empty");
    [Changes] tags_add(w.item("note.txt"), "new".into());
    [Changes] tags_remove(w.item("note.txt"), "tag".into())
        after w.app.tags_add(w.item("note.txt"), "tag".into());
    [Changes] tags_rename("tag".into(), "new".into())
        after w.app.tags_add(w.item("note.txt"), "tag".into());
    [Changes] tags_delete("tag".into()) after w.app.tags_add(w.item("note.txt"), "tag".into());

    // In-vault archives
    [Reads] inspect_archive(w.id("in.zip"), None);
    [Changes Long] extract_archive(FfiExtractRequest {
        entry_id: w.id("in.zip"),
        dest_folder: "Out".into(),
        create_subfolder: false,
        password: None,
        conflict_mode: FfiConflictMode::KeepBoth,
        delete_archive: false,
    });
    [Changes Long] create_archive(FfiCreateArchiveRequest {
        items: w.item("note.txt"),
        dest_folder: String::new(),
        archive_name: "new.zip".into(),
        format: FfiArchiveFormat::Zip,
        level: FfiCompressionLevel::Store,
        password: None,
        encrypt_headers: false,
        delete_originals: false,
    });

    // Settings, container maintenance & security
    [Reads] get_settings();
    [Reads] save_settings(FfiSettingsInput {
        auto_lock_minutes: 5,
        lock_when_hidden: false,
        playback_keeps_unlocked: false,
        remember_last_vault: true,
        wipe_after_import: None,
        container_grow: None,
        delete_after_import: None,
        delete_for_good: None,
        theme_mode: None,
        dark_surface: None,
        light_surface: None,
        accent_preset: None,
        custom_accent_hex: None,
        ui_density: None,
        text_scale: None,
        reduced_motion: None,
    });
    [Reads] app_info();
    [Reads] vault_size();
    [Reads] vault_details();
    [Changes Local] grow_container(None);
    [Reads] container_compaction_plan();
    [Changes Local] compact_container() after w.app.grow_container(None);
    [Reads Long] check_container();
    [Changes Long Local] protect_vault();
    [Changes Long Local] unprotect_vault() after drop(w.app.protect_vault());
    [Reads Long] save_open_version(false);
    [Reads Long] convert_vault(w.outside("converted"), PASSWORD.into(), true, false, false);
    [Reads Synced] sync_status();
    [Reads Synced] cleanup_details();
    [Changes Synced Long Local] clean_up(false) after w.app.fm_delete(w.item("note.txt"));

    // Merging another copy of the vault
    [Reads] merge_copies();
    [Reads] pick_merge_folder() after w.picks("Other copy");
    [Reads] pick_merge_keyfile() after w.picks("new.txt");
    [Reads Long] open_merge(w.outside("Other copy"), None) after {
        w.picks("Other copy");
        w.app.pick_merge_folder()
    };
    [Changes Long] run_merge(NO_DECISION, true) after {
        w.picks("Other copy");
        let _ = w.app.pick_merge_folder();
        w.app.open_merge(w.outside("Other copy"), None)
    };
    [Reads] close_merge();

    // Recovery & passwords
    [Reads] pick_recover_dest() after w.picks("empty");
    [Reads Untried] recover_dest_from_name("Recovered".into(), None);
    [Reads Untried] copy_dest_from_name("Copy".into(), None, false);
    [Reads Long] recover_container(w.outside("recovered"), PASSWORD.into(), false);
    [Reads Long] recover_container_into_dir(
        w.outside("Photos"), w.outside("empty"), PASSWORD.into(), PASSWORD.into(), false
    ) after w.app.lock();
    [Changes Local] change_password(PASSWORD.into(), "another-test-pass".into(), Some("low".into()));
    [Changes Long Local] rekey_vault(PASSWORD.into());
    [Reads] kdf_benchmark();

    // Android biometric quick unlock
    [Reads Untried] quick_status();
    [Reads Untried] quick_unlock();
    [Reads Untried] quick_enable(PASSWORD.into(), None, None, false);
    [Reads Untried] quick_set_policy(None, None, false, None);
    [Reads Untried] quick_disable();
    [Reads Untried] quick_lock_require_password();

    // PDF viewer
    [Reads] open_pdf(w.id("guide.pdf"), None);
    [Reads] render_pdf_page(w.token(), 0, 100) after w.opens_pdf();
    [Reads] search_pdf(w.token(), "pyxis".into()) after w.opens_pdf();
    [Reads] close_pdf(None);

    // Disc images
    [Reads] inspect_disc(w.id("disc.iso"));
    [Reads] list_disc_folder(w.token(), 0) after w.opens_disc();
    [Reads] get_disc_image(w.token(), w.on_disc("pic.png")) after w.opens_disc();
    [Reads] read_disc_text(w.token(), w.on_disc("note.txt")) after w.opens_disc();
    [Reads] open_disc_pdf(w.token(), w.on_disc("guide.pdf"), None) after w.opens_disc();
    [Changes Long] extract_disc(FfiDiscExtractRequest {
        token: w.token(),
        items: vec![],
        dest_folder: "Disc".into(),
        create_subfolder: false,
        conflict_mode: FfiConflictMode::KeepBoth,
    }) after w.opens_disc();
    [Reads] close_disc(None);

    // Text editor, search, metadata, duplicates
    [Reads] read_text_file(w.id("note.txt"));
    [Changes] save_text_file(w.id("note.txt"), "changed".into());
    [Changes] create_text_file(String::new(), "new.txt".into(), "text".into());
    [Reads] search_text_files("hello".into());
    [Changes] strip_image_metadata(w.id("pic.png"));
    [Reads Long] find_duplicates();
    [Changes Long Local] find_dates();

    // Keyfile 2FA & recovery key
    [Reads] pick_keyfile() after w.picks("new.txt");
    [Reads] use_keyfile(w.outside("new.txt"));
    [Reads] generate_keyfile();
    [Reads] clear_pending_keyfile();
    [Changes Local] generate_recovery_key(PASSWORD.into());
    [Changes Local] remove_recovery_key(PASSWORD.into());
    [Changes Selected Local] unlock_with_recovery_key(
        template(w.kind).recovery_key.to_string(), "another-test-pass".into(), true, false
    ) after w.selects_again();
    [Changes Local] set_keyfile(PASSWORD.into(), true) after {
        w.picks("new.txt");
        w.app.pick_keyfile()
    };
}

const NO_DECISION: FfiMergeDecision = FfiMergeDecision {
    keep_ours: Vec::new(),
    keep_theirs: Vec::new(),
    delete: Vec::new(),
};

trait Outcome {
    fn outcome(self) -> Result<(), String>;
}

impl<T> Outcome for Result<T, FfiError> {
    fn outcome(self) -> Result<(), String> {
        self.map(drop)
            .map_err(|e| format!("{}: {}", e.code, e.message))
    }
}

macro_rules! never_fails {
    ($($t:ty),+) => {$(
        impl Outcome for $t {
            fn outcome(self) -> Result<(), String> {
                Ok(())
            }
        }
    )+};
}
never_fails!(
    (),
    bool,
    u64,
    FfiMainThreadLag,
    FfiPlatformInfo,
    FfiSettingsView,
    FfiAppInfo
);

// ---- What they are tried on --------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Single,
    Synced,
    /// On pyxisOS.
    PyxisOs,
    /// Not unlocked.
    Locked,
    /// Opened without changing anything, as from a USB stick.
    ViewedSingle,
    ViewedSynced,
    /// One of the two copies of the superblock is damaged.
    Damaged,
    /// In another app, such as one for a server, which only shows it.
    Remote,
    /// In another app that lets Pyxis change it.
    RemoteToChange,
    /// In the TV app.
    TvSingle,
    TvSynced,
}

impl Kind {
    /// What must not change, whatever the app asks for.
    const VIEW_ONLY: [Kind; 7] = [
        Kind::Locked,
        Kind::ViewedSingle,
        Kind::ViewedSynced,
        Kind::Damaged,
        Kind::Remote,
        Kind::TvSingle,
        Kind::TvSynced,
    ];

    fn is_synced(self) -> bool {
        matches!(
            self,
            Kind::Synced
                | Kind::ViewedSynced
                | Kind::Remote
                | Kind::RemoteToChange
                | Kind::TvSynced
        )
    }

    fn is_remote(self) -> bool {
        matches!(self, Kind::Remote | Kind::RemoteToChange)
    }

    fn is_tv(self) -> bool {
        matches!(self, Kind::TvSingle | Kind::TvSynced)
    }
}

/// A 2 x 2 picture with a comment in it.
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x02\x00\x00\x00\x02\x08\x02\
\x00\x00\x00\xfd\xd4\x9as\x00\x00\x00\x0etEXtAuthor\x00someone\xbf\x83\xd1\xc0\x00\x00\x00\x10\
IDATx\x9ccPph\x00\"\x06\x08\x05\x00\x17\x0e\x03\x81\xa1\xb7u\x01\x00\x00\x00\x00IEND\xaeB`\x82";

/// Says when it was made.
const DATED_MP4: &[u8] =
    b"\0\0\0\x10ftypisom\0\0\0\0\0\0\0\x1cmoov\0\0\0\x14mvhd\0\0\0\0\xe8\0\0\0\0\0\0\0";

/// Has `in.txt` in it.
const ZIP: &[u8] = b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00!\x00\x86\xa6\x106\x05\x00\x00\x00\
\x05\x00\x00\x00\x06\x00\x00\x00in.txthelloPK\x01\x02\x14\x03\x14\x00\x00\x00\x00\x00\x00\x00!\x00\
\x86\xa6\x106\x05\x00\x00\x00\x05\x00\x00\x00\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x80\
\x01\x00\x00\x00\x00in.txtPK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x004\x00\x00\x00)\x00\x00\x00\x00\
\x00";

const PDF: &str = concat!(
    "%PDF-1.4\n",
    "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
    "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
    "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >> endobj\n",
    "trailer << /Size 4 /Root 1 0 R >>\n%%EOF\n"
);

/// A vault to copy, because making one takes longer.
struct Template {
    vault: TempDir,
    /// The same vault, as another device has changed it.
    other: TempDir,
    ids: HashMap<&'static str, String>,
    recovery_key: Zeroizing<String>,
}

fn template(kind: Kind) -> &'static Template {
    static SINGLE: OnceLock<Template> = OnceLock::new();
    static SYNCED: OnceLock<Template> = OnceLock::new();
    let slot = if kind.is_synced() { &SYNCED } else { &SINGLE };
    slot.get_or_init(|| Template::new(kind.is_synced()))
}

impl Template {
    fn new(is_synced: bool) -> Template {
        let (vault, other) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let (dir, password) = (vault.path(), PASSWORD.as_bytes());
        let (header, key, lock, mut c) = if is_synced {
            Container::create_packs_for_tests(dir, password, Algorithm::DEFAULT, PAGE, false)
        } else {
            Container::create_for_tests(dir, password, Algorithm::DEFAULT, PAGE, 256)
        }
        .unwrap();
        let mut disc = IsoBuilder::new("DISC");
        disc.file("pic.png", PNG);
        disc.file("note.txt", b"hello from the disc");
        disc.file("guide.pdf", PDF.as_bytes());
        let files: [(&str, &[u8]); 8] = [
            ("note.txt", b"hello"),
            ("Trip/day.txt", b"hello"),
            ("pic.png", PNG),
            ("dated.mp4", DATED_MP4),
            ("in.zip", ZIP),
            ("guide.pdf", PDF.as_bytes()),
            ("disc.iso", &disc.build().bytes),
            ("clip.mp4", b"\x00\x00\x00\x10ftypisom\x00\x00\x00\x00"),
        ];
        let ids = files
            .into_iter()
            .map(|(name, data)| (name, store::to_hex(&c.add(&lock, name, data).unwrap())))
            .collect();
        let (with_recovery, recovery_key) = vault::add_recovery_slot(&header, &key).unwrap();
        store::replace_header(dir, &header, &with_recovery).unwrap();
        drop((c, lock));

        copy_dir(dir, other.path());
        let (lock, header) = store::open_exclusive(other.path()).unwrap();
        let key = vault::unlock(&header, password).unwrap();
        let mut c = Container::open(other.path(), key, &lock).unwrap();
        c.add(&lock, "from elsewhere.txt", b"hello").unwrap();
        drop((c, lock));
        Template {
            vault,
            other,
            ids,
            recovery_key: recovery_key.to_formatted(),
        }
    }
}

/// The app, with a vault, on a device whose user always answers.
struct World {
    kind: Kind,
    app: PyxisHandle,
    host: Arc<Host>,
    /// From an earlier call.
    token: RefCell<String>,
}

struct Host {
    tmp: TempDir,
    /// What the user picks next.
    pick: Mutex<PathBuf>,
    /// The app that has the vault lets Pyxis change it.
    takes_files: bool,
}

impl World {
    fn new(kind: Kind) -> World {
        let host = Arc::new(Host {
            tmp: TempDir::new().unwrap(),
            pick: Mutex::default(),
            takes_files: kind == Kind::RemoteToChange,
        });
        let world_dir = host.tmp.path().to_path_buf();
        for dir in ["Photos", "Other copy", "empty", "folder", "app"] {
            fs::create_dir(world_dir.join(dir)).unwrap();
        }
        copy_dir(template(kind).vault.path(), &world_dir.join("Photos"));
        copy_dir(template(kind).other.path(), &world_dir.join("Other copy"));
        fs::write(world_dir.join("new.txt"), b"a new file").unwrap();
        fs::write(world_dir.join("folder/a.txt"), b"in a folder").unwrap();
        fs::write(world_dir.join("large.bin"), vec![7; 2 << 20]).unwrap();
        *host.pick.lock().unwrap() = world_dir.join("Photos");

        let dir = Some(world_dir.join("app"));
        let events = Arc::new(FfiEventSink::default());
        let providers = HostProviders {
            events: events.clone(),
            paths: Arc::new(StaticPathsProvider {
                config_dir: dir.clone(),
                data_dir: dir,
            }),
            picker: host.clone(),
            share: host.clone(),
            ..HostProviders::default()
        };
        let service = AppService::new_restricted(providers, kind == Kind::PyxisOs, kind.is_tv());
        service.load_settings();
        let world = World {
            kind,
            app: PyxisHandle {
                mpv_reg_id: mpv_stream::register_service(&service),
                service,
                events,
            },
            host,
            token: RefCell::default(),
        };
        world.open();
        world
    }

    /// Locks the vault, which can be opened again then.
    fn selects_again(&self) {
        self.app.lock();
        if self.kind.is_remote() {
            self.app.pick_remote_vault().unwrap().unwrap();
        } else {
            self.app.select_folder_path(self.selected()).unwrap();
        }
    }

    fn open(&self) {
        self.selects_again();
        match self.kind {
            Kind::Locked => return,
            Kind::ViewedSingle | Kind::ViewedSynced => {
                self.app.unlock_readonly(PASSWORD.into()).unwrap();
            }
            Kind::Damaged => {
                // Not the newer one, in which the files are.
                let file = self.dir("Photos").join("vault.pxc");
                let good = fs::read(&file).unwrap();
                for slot in [0, 1] {
                    let mut bad = good.clone();
                    bad[slot * PAGE as usize + 50] ^= 0xff;
                    fs::write(&file, bad).unwrap();
                    self.app.unlock(PASSWORD.into()).unwrap();
                    let entries = self.app.list_entries().unwrap().entries;
                    if entries.len() == template(self.kind).ids.len() {
                        break;
                    }
                    self.selects_again();
                }
            }
            _ => self.app.unlock(PASSWORD.into()).unwrap(),
        }
        let info = self.app.vault_info().unwrap();
        let can_be_changed = matches!(
            self.kind,
            Kind::Single | Kind::Synced | Kind::PyxisOs | Kind::RemoteToChange
        );
        assert_eq!(info.read_only, !can_be_changed || ANDROID_TV);
        let entries = self.app.list_entries().unwrap().entries;
        assert_eq!(entries.len(), template(self.kind).ids.len());
    }

    /// Everything in the vault's folder, wherever that is, or nothing if the
    /// vault was deleted. On a TV, everything
    /// but what Pyxis has for itself.
    fn snapshot(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        if self.kind.is_tv() {
            read_dir(self.host.tmp.path(), &mut files);
            files.retain(|path, _| !path.starts_with(self.dir("app")));
        } else if self.dir("Photos").exists() {
            read_dir(&self.dir("Photos"), &mut files);
            files.retain(|path, _| !path.ends_with(LOCK_FILE));
        }
        files
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.host.tmp.path().join(name)
    }

    fn outside(&self, name: &str) -> String {
        self.dir(name).to_str().unwrap().into()
    }

    /// The folder that this app has selected, which is a mirror if the vault
    /// is in another app.
    fn selected(&self) -> String {
        if !self.kind.is_remote() {
            return self.outside("Photos");
        }
        let vaults = self.app.list_vaults().unwrap().vaults;
        let vault = vaults.into_iter().find(|v| v.kind == "remote");
        vault.map(|v| v.id).unwrap()
    }

    fn picks(&self, name: &str) {
        *self.host.pick.lock().unwrap() = self.dir(name);
    }

    fn drops(&self, name: &str) {
        (self.app).on_drag_drop("drop".into(), vec![self.outside(name)]);
    }

    fn id(&self, name: &str) -> String {
        template(self.kind).ids[name].clone()
    }

    fn item(&self, name: &str) -> Vec<FfiItemRef> {
        vec![FfiItemRef::Entry { id: self.id(name) }]
    }

    fn rename(&self, name: &str, to: &str) -> FfiOpRequest {
        FfiOpRequest {
            op: FfiOpKind::Rename,
            items: self.item(name),
            dest: None,
            new_name: Some(to.into()),
        }
    }

    fn profile(&self) -> FfiDirectProfile {
        FfiDirectProfile {
            id: "none".into(),
            label: "None".into(),
            protocol: "webdav".into(),
            host: "https://127.0.0.1:1".into(),
            port: None,
            username: "none".into(),
            remote_path: "/".into(),
            bucket: None,
            region: None,
            path_style: false,
            pinned_host_key_sha256: None,
            credential_mode: "ask_every_time".into(),
            pinned: false,
        }
    }

    fn token(&self) -> String {
        self.token.borrow().clone()
    }

    fn keep_token(&self, token: Option<String>) {
        *self.token.borrow_mut() = token.unwrap_or_default();
    }

    fn opens_pdf(&self) {
        let pdf = self.app.open_pdf(self.id("guide.pdf"), None);
        self.keep_token(pdf.ok().and_then(|pdf| pdf.doc_token));
    }

    fn opens_disc(&self) {
        let disc = self.app.inspect_disc(self.id("disc.iso"));
        self.keep_token(disc.ok().map(|disc| disc.token));
    }

    fn on_disc(&self, name: &str) -> u32 {
        let folder = self.app.list_disc_folder(self.token(), 0);
        let members = folder.map(|f| f.children).unwrap_or_default();
        (members.iter().find(|m| m.name == name)).map_or(0, |m| m.index)
    }
}

impl Host {
    fn picked(&self) -> PathBuf {
        self.pick.lock().unwrap().clone()
    }

    fn in_vault(&self, uri: &str) -> PathBuf {
        let path = uri.strip_prefix("content://app/").unwrap();
        self.tmp.path().join("Photos").join(path)
    }
}

/// `content://app/<path in the vault>`
impl FilePickerProvider for Host {
    fn pick_folder(&self, _title: Option<&str>) -> Result<Option<PathBuf>, AppError> {
        Ok(Some(self.picked()))
    }

    fn pick_file(
        &self,
        _title: Option<&str>,
        _filter_name: &str,
        _extensions: &[&str],
    ) -> Result<Option<PathBuf>, AppError> {
        Ok(Some(self.picked()))
    }

    fn pick_files(&self) -> Result<Option<Vec<PickedEntry>>, AppError> {
        let file = self.tmp.path().join("new.txt");
        Ok(Some(vec![PickedEntry::Path(file)]))
    }

    fn save_file(&self, suggested_name: &str) -> Result<Option<PathBuf>, AppError> {
        Ok(Some(self.tmp.path().join(suggested_name)))
    }

    fn pick_remote_tree(&self) -> Result<Option<PickedTreeInfo>, AppError> {
        Ok(Some(PickedTreeInfo {
            uri: "content://app/tree/root".into(),
            root_id: "root".into(),
            name: "Photos".into(),
        }))
    }

    fn release_tree(&self, _tree_uri: &str) -> Result<(), AppError> {
        Ok(())
    }

    fn list_tree_children(&self, _tree: &str, folder: &str) -> Result<Vec<DocChild>, AppError> {
        let folder = folder.strip_prefix("root").unwrap();
        let dir = (self.tmp.path().join("Photos")).join(folder.trim_start_matches('/'));
        let items = fs::read_dir(dir).unwrap().map(Result::unwrap);
        Ok(items
            .map(|item| {
                let name = item.file_name().into_string().unwrap();
                let meta = item.metadata().unwrap();
                DocChild {
                    id: format!("root{folder}/{name}"),
                    uri: format!("content://app{folder}/{name}"),
                    name,
                    mime: if meta.is_dir() { DIR_MIME } else { "" }.into(),
                    size: if meta.is_dir() { 0 } else { meta.len() },
                    flags: if self.takes_files {
                        FLAG_DIR_SUPPORTS_CREATE
                    } else {
                        0
                    },
                    modified: 0,
                }
            })
            .collect())
    }

    fn open_content_read(&self, uri: &str) -> Result<File, AppError> {
        let path = match uri.strip_prefix("content://app/").unwrap() {
            "shared.txt" => self.tmp.path().join("new.txt"),
            path => self.tmp.path().join("Photos").join(path),
        };
        Ok(File::open(path).unwrap())
    }

    fn can_change_tree(&self, _tree_uri: &str) -> bool {
        self.takes_files
    }

    fn create_document(
        &self,
        _tree: &str,
        parent: Option<&str>,
        name: &str,
        _mime: &str,
    ) -> Result<(String, String), AppError> {
        let uri = format!("{}/{name}", parent.unwrap());
        File::create_new(self.in_vault(&uri)).unwrap();
        Ok((uri, name.into()))
    }

    fn open_content_write(&self, uri: &str) -> Result<File, AppError> {
        Ok(File::create(self.in_vault(uri)).unwrap())
    }

    fn discard_document(&self, uri: &str) -> bool {
        fs::remove_file(self.in_vault(uri)).is_ok()
    }
}

impl ShareProvider for Host {
    fn take_shared_uris(&self) -> Vec<String> {
        vec!["content://app/shared.txt".into()]
    }
}

fn read_dir(dir: &Path, files: &mut BTreeMap<PathBuf, Vec<u8>>) {
    for item in fs::read_dir(dir).unwrap() {
        let path = item.unwrap().path();
        if path.is_dir() {
            read_dir(&path, files);
        } else {
            // Windows lets nobody read the lock while the vault is open.
            let is_lock = path.ends_with(LOCK_FILE);
            let data = (!is_lock).then(|| fs::read(&path).unwrap());
            files.insert(path, data.unwrap_or_default());
        }
    }
}

fn copy_dir(from: &Path, to: &Path) {
    let mut files = BTreeMap::new();
    read_dir(from, &mut files);
    files.retain(|path, _| !path.ends_with(LOCK_FILE));
    for (path, data) in files {
        let path = to.join(path.strip_prefix(from).unwrap());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }
}

// ---- The tests ---------------------------------------------------------------

/// All of them at once, so that a change to one rule shows everything it does.
#[track_caller]
fn assert_none(wrong: Vec<String>) {
    assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
}

#[test]
fn every_call_has_a_label() {
    // What the app can call is what the bridge was generated for.
    let bridge: BTreeSet<_> = include_str!("../frb_generated.rs")
        .split("debug_name: \"")
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap())
        .map(|name| name.strip_prefix("PyxisHandle_").unwrap_or(name))
        .collect();
    assert!(bridge.len() > 100, "{bridge:?}");
    let mut labelled: Vec<_> = CALLS.iter().map(|call| call.name).collect();
    labelled.extend(NOT_IN_CALLS);
    let mut wrong = Vec::new();
    for name in &bridge {
        match labelled.iter().filter(|l| *l == name).count() {
            1 => {}
            n => wrong.push(format!("{name} is {n} times in CALLS")),
        }
    }
    for name in labelled.iter().filter(|name| !bridge.contains(**name)) {
        wrong.push(format!("{name} is in CALLS, but not in the bridge"));
    }
    for call in CALLS {
        let does = [Reads, Changes, Previews, Exports];
        if does.into_iter().filter(|label| call.is(*label)).count() != 1 {
            wrong.push(format!(
                "{}: {:?} does not say what it does",
                call.name, call.labels
            ));
        }
    }
    assert_none(wrong);
}

#[test]
fn every_call_does_what_its_label_says() {
    if ANDROID_TV {
        return; // No vault can be changed there.
    }
    let mut wrong = Vec::new();
    for call in CALLS {
        let world = World::new(if call.is(Remote) {
            Kind::Remote
        } else if call.is(Synced) {
            Kind::Synced
        } else {
            Kind::Single
        });
        (call.prepare)(&world);
        let before = world.snapshot();
        let operations = world.app.service.operations_begun();
        let result = (call.run)(&world);
        let is_operation = world.app.service.operations_begun() > operations;
        let has_changed = world.snapshot() != before;
        let mut check = |is_right: bool, what: &str| {
            if !is_right {
                wrong.push(format!(
                    "{} {:?}: {what} ({result:?})",
                    call.name, call.labels
                ));
            }
        };
        if call.is(Untried) {
            check(result.is_err(), "can be tried");
        } else {
            check(result.is_ok(), "fails");
            check(call.is(Long) == is_operation, "is it an operation?");
        }
        check(is_operation <= call.is(Long), "is an operation");
        if !call.is(Previews) {
            check(call.is(Changes) == has_changed, "does it change the vault?");
        }
    }
    assert_none(wrong);
}

#[test]
fn law20_a_vault_that_can_only_be_viewed_is_never_changed() {
    let mut wrong = Vec::new();
    for kind in Kind::VIEW_ONLY {
        for call in CALLS {
            // On this device, that vault can be changed by opening it again.
            if call.is(Selected) && kind != Kind::Remote && !kind.is_tv() {
                continue;
            }
            let world = World::new(kind);
            let before = world.snapshot();
            (call.prepare)(&world);
            let result = (call.run)(&world);
            if world.snapshot() != before {
                wrong.push(format!("{kind:?}: {} changes the vault", call.name));
            }
            if call.is(Changes) && result.is_ok() {
                wrong.push(format!("{kind:?}: {} is not refused", call.name));
            }
            // What it left open. Elsewhere that can be the vault as it is meant
            // to be opened, to be changed.
            if kind == Kind::Remote || kind.is_tv() {
                let _ = world.app.fm_mkdir("Afterwards".into());
                if world.snapshot() != before {
                    wrong.push(format!("{kind:?}: {} lets the vault be changed", call.name));
                }
            }
        }
    }
    assert_none(wrong);
}

#[test]
fn law20_a_vault_in_another_app_is_only_changed_by_what_is_safe_there() {
    if ANDROID_TV {
        return; // No vault can be changed there.
    }
    let mut wrong = Vec::new();
    for call in CALLS {
        let world = World::new(Kind::RemoteToChange);
        (call.prepare)(&world);
        let before = world.snapshot();
        let result = (call.run)(&world);
        let after = world.snapshot();
        let is_to_change = call.is(Changes) && !call.is(Local);
        if (after != before) != is_to_change {
            wrong.push(format!(
                "{}: does it change the vault? ({result:?})",
                call.name
            ));
        }
        if call.is(Changes) && result.is_ok() != is_to_change {
            wrong.push(format!("{}: is it refused? ({result:?})", call.name));
        }
        // Another app may have no way to replace a file at once.
        let is_replaced = |(path, old): (&PathBuf, &Vec<u8>)| after.get(path) != Some(old);
        if before.iter().any(is_replaced) {
            wrong.push(format!("{}: changes a file that is there", call.name));
        }
    }
    assert_none(wrong);
}

#[test]
fn nothing_decrypted_is_saved_on_pyxis_os_or_a_tv() {
    let mut wrong = Vec::new();
    for kind in [Kind::PyxisOs, Kind::TvSingle, Kind::TvSynced] {
        for call in CALLS.iter().filter(|call| call.is(Exports)) {
            let world = World::new(kind);
            (call.prepare)(&world);
            match (call.run)(&world) {
                Err(e) if e.starts_with("not-on-this-device") => {}
                other => wrong.push(format!("{kind:?}: {}: {other:?}", call.name)),
            }
        }
    }
    assert_none(wrong);
}
