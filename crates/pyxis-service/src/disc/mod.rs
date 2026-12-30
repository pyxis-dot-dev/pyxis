//! Disc images (`.iso`) stored in the vault, read with `pyxis-disc`.
//!
//! Security invariants:
//! - The image never leaves the vault: sectors are decrypted page by page
//!   into `Zeroizing` RAM ([`VaultSectorSource`]); members are read through
//!   [`MemberReader`] (64 KiB `Zeroizing` window) and extracted straight into
//!   vault pages through the archive extraction sink. No plaintext file, no
//!   export (`LAW-03.5`).
//! - One disc is open per session, behind a random 128-bit token compared
//!   in constant time. Lock drops it and wipes its names.
//! - Member names reach a vault path only through [`member_path`] (Vault
//!   Law 11); names shown to the user go through `display_name`. Names are
//!   never logged and never put into error messages (`LAW-07.2`).

mod extract;
pub mod source;
mod video;

pub use self::extract::{DiscExtractRequest, DiscExtractResult};
pub use self::source::VaultSectorSource;
pub use self::video::{DiscDvd, DiscDvdTitle, DiscVideoItem, DiscVideoStream};

use crate::archive::guard::{MAX_ARCHIVE_DEPTH, display_name, sanitize_member_path};
use crate::archive::progress::ByteProgress;
use crate::archive::reader::VaultEntryReader;
use crate::errors::AppError;
use crate::{AppService, Session, cmp_ignore_case, media, parse_id};
use pyxis_core::problem::Problem;
use pyxis_core::store;
use pyxis_core::vault::EntryId;
use pyxis_disc::{
    DiscError, DiscImage, DiscLimits, DvdVideo, EntryKind, MemberReader, Skipped, Tree, dvd_video,
    inspect,
};
use serde::Serialize;
use std::io::{self, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// How much of a file is read between two looks at whether it is still wanted.
const READ_PART: usize = 4 * 1024 * 1024;

/// Reads one member of an open disc (`Read + Seek`, straight from the vault).
pub type DiscMemberReader = MemberReader<VaultSectorSource>;

/// The vault path for member `index` of `img`, or why it must be skipped.
///
/// Each name is checked on its own first. Joliet, Rock Ridge and raw ISO
/// identifiers can carry `/` or `\` inside one name, or be empty (Rock
/// Ridge `NM`), and such a name must never add or remove a folder level:
/// an empty last name would otherwise trim to its parent's path and alias
/// it. The joined path then goes through the same `sanitize_member_path` as
/// archive members, and must keep exactly one segment per disc name.
pub fn member_path(img: &DiscImage, index: usize) -> Result<String, &'static str> {
    let segments = img.path_segments(index);
    if segments.is_empty() {
        return Err("not a disc member");
    }
    if segments.iter().any(|s| s.is_empty()) {
        return Err("empty disc name");
    }
    if segments.iter().any(|s| s.contains(['/', '\\'])) {
        return Err("slash inside a disc name");
    }
    let path = sanitize_member_path(&segments.join("/"), MAX_ARCHIVE_DEPTH)?;
    if path.split('/').count() != segments.len() {
        return Err("disc name changed the folder depth");
    }
    Ok(path)
}

/// The disc open in this session.
pub struct ActiveDisc {
    token: Zeroizing<String>,
    pub(crate) entry_id: EntryId,
    pub(crate) size: u64,
    pub(crate) image: DiscImage,
    pub(crate) dvd: Option<DvdVideo>,
    /// Children of every folder, folders first, then by name.
    children: Vec<Vec<usize>>,
}

impl Drop for ActiveDisc {
    fn drop(&mut self) {
        for e in &mut self.image.entries {
            e.name.zeroize();
        }
        let v = &mut self.image.volume;
        for s in [
            &mut v.volume_id,
            &mut v.system_id,
            &mut v.volume_set_id,
            &mut v.publisher_id,
            &mut v.preparer_id,
            &mut v.application_id,
        ] {
            s.zeroize();
        }
    }
}

impl ActiveDisc {
    fn new(
        token: Zeroizing<String>,
        entry_id: EntryId,
        size: u64,
        image: DiscImage,
        dvd: Option<DvdVideo>,
    ) -> Self {
        let mut children = vec![Vec::new(); image.entries.len()];
        for (i, e) in image.entries.iter().enumerate().skip(1) {
            children[e.parent].push(i);
        }
        for list in &mut children {
            list.sort_by(|&a, &b| {
                let (ea, eb) = (&image.entries[a], &image.entries[b]);
                (eb.kind == EntryKind::Dir)
                    .cmp(&(ea.kind == EntryKind::Dir))
                    .then_with(|| cmp_ignore_case(&ea.name, &eb.name))
            });
        }
        Self {
            token,
            entry_id,
            size,
            image,
            dvd,
            children,
        }
    }

    pub(crate) fn children(&self, index: usize) -> &[usize] {
        self.children.get(index).map_or(&[], Vec::as_slice)
    }

    fn member(&self, index: usize) -> DiscMember {
        let e = &self.image.entries[index];
        let is_dir = e.kind == EntryKind::Dir;
        let problem = match member_path(&self.image, index) {
            Err(reason) => Some(reason.to_owned()),
            Ok(_) if e.zisofs => Some("compressed (zisofs) file".to_owned()),
            Ok(_) => None,
        };
        DiscMember {
            index,
            name: display_name(&e.name),
            kind: if is_dir {
                "folder"
            } else {
                media::kind_of(&e.name)
            },
            is_dir,
            size: e.size,
            modified: e.modified,
            hidden: e.hidden,
            child_count: if is_dir {
                self.children(index).len()
            } else {
                0
            },
            problem,
        }
    }
}

/// One file or folder of an open disc, for the browser.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscMember {
    pub index: usize,
    /// Display name (hostile characters replaced; not a path).
    pub name: String,
    /// `"folder"`, or the viewer kind from `media::kind_of`.
    pub kind: &'static str,
    pub is_dir: bool,
    pub size: u64,
    /// Unix seconds.
    pub modified: Option<i64>,
    pub hidden: bool,
    pub child_count: usize,
    /// Why this member cannot be opened or extracted (unsafe name, zisofs).
    pub problem: Option<String>,
}

/// One folder of an open disc and its direct children.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscFolder {
    pub index: usize,
    pub parent: Option<usize>,
    /// Display path from the disc root (`""` for the root).
    pub path: String,
    pub children: Vec<DiscMember>,
}

/// Entries the parser left out, by reason.
#[derive(Debug, Clone, Copy, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscSkipped {
    pub symlinks: usize,
    pub special: usize,
    pub malformed: usize,
    pub loops: usize,
    pub too_deep: usize,
    pub out_of_range: usize,
    pub unsupported: usize,
}

impl From<Skipped> for DiscSkipped {
    fn from(s: Skipped) -> Self {
        Self {
            symlinks: s.symlinks,
            special: s.special,
            malformed: s.malformed,
            loops: s.loops,
            too_deep: s.too_deep,
            out_of_range: s.out_of_range,
            unsupported: s.unsupported,
        }
    }
}

/// One El Torito boot image (information only).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscBootEntry {
    pub platform: &'static str,
    pub bootable: bool,
    /// `"none"`, `"floppy"` or `"hard disk"`.
    pub emulation: &'static str,
}

/// What [`AppService::inspect_disc`] returns. Carries the disc token, so
/// it has no `Debug` (`LAW-07.1`).
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscInfo {
    /// Handle for the other disc calls. Dies on Lock or the next open.
    pub token: String,
    pub entry_id: String,
    pub volume_label: String,
    pub system_id: String,
    pub publisher: String,
    pub preparer: String,
    pub application: String,
    pub created: Option<i64>,
    pub modified: Option<i64>,
    /// Which names the tree uses: `"iso9660"`, `"joliet"` or `"rockRidge"`.
    pub names: &'static str,
    pub joliet: bool,
    pub rock_ridge: bool,
    pub udf: bool,
    pub boot: Vec<DiscBootEntry>,
    pub file_count: usize,
    pub folder_count: usize,
    pub total_bytes: u64,
    pub image_bytes: u64,
    pub skipped: DiscSkipped,
    /// The disc's DVD-Video titles, if it is one.
    pub dvd: Option<DiscDvd>,
    pub root: DiscFolder,
}

/// A user-facing error for a parser error. Never contains a member name.
pub(crate) fn disc_error(e: DiscError) -> AppError {
    match e {
        DiscError::Io(io) => io_error(&io),
        DiscError::Malformed(_) => AppError::with(Problem::Damaged, e.to_string()),
        _ => AppError::with(Problem::InvalidInput, e.to_string()),
    }
}

pub fn io_error(io: &io::Error) -> AppError {
    match io.kind() {
        io::ErrorKind::PermissionDenied => AppError::locked(),
        crate::archive::reader::CANCELLED => AppError::from("Cancelled."),
        io::ErrorKind::HostUnreachable => AppError::kind(Problem::Unreachable),
        _ => AppError::with(
            Problem::Damaged,
            format!("The disc image could not be read: {io}"),
        ),
    }
}

fn new_token() -> Result<Zeroizing<String>, AppError> {
    let mut bytes = Zeroizing::new([0u8; 16]);
    getrandom::fill(&mut *bytes)
        .map_err(|_| AppError::with(Problem::Other, "Could not generate a disc token."))?;
    Ok(Zeroizing::new(store::to_hex(&*bytes)))
}

pub(crate) fn get_active_disc(session: &Session, token: &str) -> Result<Arc<ActiveDisc>, AppError> {
    if session.closed.load(Ordering::SeqCst) {
        return Err(AppError::locked());
    }
    match crate::guard(&session.active_disc).as_ref() {
        Some(d) if bool::from(d.token.as_bytes().ct_eq(token.as_bytes())) => Ok(Arc::clone(d)),
        _ => Err(AppError::with(
            Problem::NotFound,
            "The disc image is no longer open.",
        )),
    }
}

/// A sector source over the disc's vault entry. With `progress`, every
/// 64 KiB read sends a (throttled) update, so the bar moves inside a large
/// member instead of only between members; it must count into `bytes_read`.
pub(crate) fn disc_source(
    session: &Arc<Session>,
    disc: &ActiveDisc,
    cancel: Arc<AtomicBool>,
    bytes_read: Arc<AtomicU64>,
    progress: Option<Arc<ByteProgress>>,
) -> VaultSectorSource {
    let reader = VaultEntryReader::new(
        Arc::clone(session),
        disc.entry_id,
        disc.size,
        cancel,
        bytes_read,
    );
    VaultSectorSource::new(match progress {
        Some(p) => reader.with_progress(p),
        None => reader,
    })
}

fn emulation_name(e: u8) -> &'static str {
    match e {
        0 => "none",
        1..=3 => "floppy",
        4 => "hard disk",
        _ => "other",
    }
}

impl AppService {
    /// Opens a disc image from the vault for browsing: reads its volume
    /// descriptors and whole file tree (bounded by `DiscLimits`). Replaces
    /// the disc open before, if any.
    pub fn inspect_disc(&self, entry_id: String) -> Result<DiscInfo, AppError> {
        self.inspect_disc_with_limits(entry_id, DiscLimits::default())
    }

    pub(crate) fn inspect_disc_with_limits(
        &self,
        entry_id: String,
        limits: DiscLimits,
    ) -> Result<DiscInfo, AppError> {
        let id = parse_id(&entry_id)?;
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let (_name, size) = session.container_meta(&id)?;
        // Only one disc tree in RAM at a time.
        drop(crate::guard(&session.active_disc).take());

        let reader = VaultEntryReader::new(
            Arc::clone(&session),
            id,
            size,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
        );
        let mut src = VaultSectorSource::new(reader);
        let parsed = catch_unwind(AssertUnwindSafe(|| {
            let image = inspect(&mut src, &limits)?;
            // Unreadable DVD tables only cost the title list: the files can
            // still be browsed, and reading a damaged one reports it.
            let dvd = dvd_video(&mut src, &image).unwrap_or(None);
            Ok((image, dvd))
        }));
        let (image, dvd) = match parsed {
            Ok(res) => res.map_err(disc_error)?,
            Err(_) => {
                return Err(AppError::with(
                    Problem::Damaged,
                    "This disc image appears damaged and could not be read safely.",
                ));
            }
        };

        let token = new_token()?;
        let disc = Arc::new(ActiveDisc::new(token.clone(), id, size, image, dvd));
        let info = disc_info(&disc, &token, &entry_id);
        {
            let mut slot = crate::guard(&session.active_disc);
            if session.closed.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            *slot = Some(disc);
        }
        Ok(info)
    }

    /// The folder `index` of the open disc and its children.
    pub fn list_disc_folder(&self, token: &str, index: usize) -> Result<DiscFolder, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let disc = get_active_disc(&session, token)?;
        folder(&disc, index)
    }

    /// A `Read + Seek` stream over one file of the open disc, read straight
    /// from the vault (nothing is extracted). Stops on Lock.
    pub fn open_disc_member(
        &self,
        token: &str,
        index: usize,
    ) -> Result<DiscMemberReader, AppError> {
        self.open_disc_member_until(token, index, &Arc::new(AtomicBool::new(false)))
    }

    fn open_disc_member_until(
        &self,
        token: &str,
        index: usize,
        stopped: &Arc<AtomicBool>,
    ) -> Result<DiscMemberReader, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let disc = get_active_disc(&session, token)?;
        let entry = file_entry(&disc, index)?;
        let reader = VaultEntryReader::new(
            Arc::clone(&session),
            disc.entry_id,
            disc.size,
            Arc::clone(stopped),
            Arc::new(AtomicU64::new(0)),
        );
        let src = VaultSectorSource::new(match session.payload_per_page() {
            Some(room) => reader.with_page_window(room as usize),
            None => reader,
        });
        MemberReader::new(src, entry).map_err(disc_error)
    }

    /// One file of the open disc, whole, in `Zeroizing` RAM, for viewers
    /// that need all the bytes (pictures, text, PDF). Refuses files over
    /// `max_bytes`.
    pub fn read_disc_member(
        &self,
        token: &str,
        index: usize,
        max_bytes: u64,
    ) -> Result<Zeroizing<Vec<u8>>, AppError> {
        self.read_disc_member_until(token, index, max_bytes, &Arc::new(AtomicBool::new(false)))
    }

    /// [`read_disc_member`](Self::read_disc_member) that ends early, with an
    /// error, when `stopped` is raised.
    pub(crate) fn read_disc_member_until(
        &self,
        token: &str,
        index: usize,
        max_bytes: u64,
        stopped: &Arc<AtomicBool>,
    ) -> Result<Zeroizing<Vec<u8>>, AppError> {
        let mut reader = self.open_disc_member_until(token, index, stopped)?;
        let size = reader.len();
        if size > max_bytes {
            return Err(AppError::with(
                Problem::InvalidInput,
                "This file is too large to open in memory.",
            ));
        }
        // The room for it is there, so its length fits a `usize`, and growing
        // never moves it. In parts, so that memory is only used for what has
        // been read when this is stopped.
        let mut out = crate::pdf::whole_file_buffer(size)?;
        while out.len() < size as usize {
            let start = out.len();
            out.resize((start + READ_PART).min(size as usize), 0);
            reader
                .read_exact(&mut out[start..])
                .map_err(|e| io_error(&e))?;
        }
        Ok(out)
    }

    /// A picture file of the open disc, whole, with its MIME type, for the
    /// image viewer (same 100 MiB cap as vault pictures).
    pub fn read_disc_image(
        &self,
        token: &str,
        index: usize,
    ) -> Result<(Zeroizing<Vec<u8>>, &'static str), AppError> {
        let mime = self.member_name_check(token, index, media::image_mime)?;
        let bytes = self.read_disc_member(token, index, media::MAX_FULL_BYTES)?;
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if crate::heic::is_heic(&bytes) {
            let session = self.current_session().ok_or_else(AppError::locked)?;
            let bmp = crate::heic::decode_for_viewer(&bytes, &|| {
                session.closed.load(std::sync::atomic::Ordering::SeqCst)
            })
            .map_err(|_| {
                if session.closed.load(std::sync::atomic::Ordering::SeqCst) {
                    AppError::locked()
                } else {
                    AppError::unsupported_media("can't show this HEIC image")
                }
            })?;
            if session.closed.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            return Ok((bmp, "image/bmp"));
        }
        Ok((bytes, mime))
    }

    /// A text file of the open disc for a read-only viewer (same 16 MiB cap
    /// and binary / UTF-8 checks as the text editor).
    pub fn read_disc_text(&self, token: &str, index: usize) -> Result<Zeroizing<String>, AppError> {
        self.member_name_check(token, index, |name| {
            (media::kind_of(name) == "text").then_some(())
        })?;
        let mut raw = self.read_disc_member(token, index, crate::text::MAX_TEXT_BYTES)?;
        crate::text::decrypted_text(&mut raw)
    }

    /// Runs `check` on member `index`'s name; `None` means the viewer
    /// cannot show it.
    fn member_name_check<T>(
        &self,
        token: &str,
        index: usize,
        check: impl Fn(&str) -> Option<T>,
    ) -> Result<T, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let disc = get_active_disc(&session, token)?;
        let entry = file_entry(&disc, index)?;
        check(&entry.name).ok_or_else(|| {
            AppError::with(Problem::InvalidInput, "This viewer cannot show that file.")
        })
    }

    /// Closes the open disc (its tree and names are wiped). With a token,
    /// only if it is still that disc.
    pub fn close_disc(&self, token: Option<&str>) {
        let Some(session) = self.current_session() else {
            return;
        };
        let mut slot = crate::guard(&session.active_disc);
        let matches = match (token, slot.as_ref()) {
            (None, _) => true,
            (Some(t), Some(d)) => bool::from(d.token.as_bytes().ct_eq(t.as_bytes())),
            (Some(_), None) => false,
        };
        if matches {
            drop(slot.take());
        }
    }
}

fn file_entry(disc: &ActiveDisc, index: usize) -> Result<&pyxis_disc::DiscEntry, AppError> {
    match disc.image.entries.get(index) {
        Some(e) if e.kind == EntryKind::File => {
            member_path(&disc.image, index).map_err(|reason| {
                AppError::with(
                    Problem::InvalidInput,
                    format!("This file cannot be opened safely ({reason})."),
                )
            })?;
            Ok(e)
        }
        Some(_) => Err(AppError::with(Problem::InvalidInput, "That is a folder.")),
        None => Err(AppError::with(
            Problem::NotFound,
            "No such file on this disc.",
        )),
    }
}

fn folder(disc: &ActiveDisc, index: usize) -> Result<DiscFolder, AppError> {
    match disc.image.entries.get(index) {
        Some(e) if e.kind == EntryKind::Dir => Ok(DiscFolder {
            index,
            parent: (index != 0).then_some(e.parent),
            path: disc
                .image
                .path_segments(index)
                .iter()
                .map(|s| display_name(s))
                .collect::<Vec<_>>()
                .join("/"),
            children: disc
                .children(index)
                .iter()
                .map(|&c| disc.member(c))
                .collect(),
        }),
        Some(_) => Err(AppError::with(
            Problem::InvalidInput,
            "That is not a folder.",
        )),
        None => Err(AppError::with(
            Problem::NotFound,
            "No such folder on this disc.",
        )),
    }
}

fn disc_info(disc: &ActiveDisc, token: &str, entry_id: &str) -> DiscInfo {
    let img = &disc.image;
    let v = &img.volume;
    let files = img
        .entries
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .count();
    let boot = img
        .flavors
        .el_torito
        .as_ref()
        .map(|et| {
            et.entries
                .iter()
                .map(|b| DiscBootEntry {
                    platform: b.platform_name(),
                    bootable: b.bootable,
                    emulation: emulation_name(b.emulation),
                })
                .collect()
        })
        .unwrap_or_default();
    DiscInfo {
        token: token.to_owned(),
        entry_id: entry_id.to_owned(),
        volume_label: v.volume_id.clone(),
        system_id: v.system_id.clone(),
        publisher: v.publisher_id.clone(),
        preparer: v.preparer_id.clone(),
        application: v.application_id.clone(),
        created: v.created,
        modified: v.modified,
        names: match img.tree {
            Tree::Iso9660 => "iso9660",
            Tree::Joliet => "joliet",
            Tree::RockRidge => "rockRidge",
        },
        joliet: img.flavors.joliet.is_some(),
        rock_ridge: img.flavors.rock_ridge,
        udf: img.flavors.udf,
        boot,
        file_count: files,
        folder_count: img.entries.len() - files - 1,
        total_bytes: img.claimed_bytes,
        image_bytes: img.image_bytes,
        skipped: img.skipped.into(),
        dvd: disc.dvd.as_ref().map(Into::into),
        root: folder(disc, 0).unwrap_or(DiscFolder {
            index: 0,
            parent: None,
            path: String::new(),
            children: Vec::new(),
        }),
    }
}

#[cfg(test)]
mod tests;
