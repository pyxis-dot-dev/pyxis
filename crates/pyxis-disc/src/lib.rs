//! Pure parsers for optical disc images stored inside a Pyxis vault.
//!
//! Supported today: ISO 9660 (levels 1–3, multi-extent files), Joliet, Rock
//! Ridge (names, symlink/device detection, deep-directory relocation) and El
//! Torito boot records (information only). UDF-only discs are detected and
//! refused with [`DiscError::UdfOnly`]. On a DVD-Video disc, [`dvd_video`]
//! lists the titles and [`open_title`] reads one as a single video stream.
//!
//! The crate does no I/O of its own. Every byte comes through a
//! [`SectorSource`] (2048-byte sectors), so the caller decides where the
//! image lives (for Pyxis: decrypted page by page from a vault entry, never
//! from a plaintext file). The image is untrusted: every length, extent and
//! link is checked against the image size and the [`DiscLimits`] before it
//! is used, directory loops are cut with a visited set, and parsing never
//! panics (Vault Law 14).
//!
//! Member names are returned raw (decoded, not sanitized). A caller that
//! turns them into paths must run them through its own path guard (Vault
//! Law 11); in Pyxis that is `pyxis-service`'s `sanitize_member_path`.
//! Errors never carry a member name, so logging one cannot leak it.

mod dvd;
mod eltorito;
mod iso9660;
mod reader;
mod susp;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
#[cfg(test)]
mod tests;
mod text;

use std::fmt;
use std::io;

pub use dvd::{DvdTitle, DvdVideo, MAX_DVD_TITLES, dvd_video, is_scrambled, open_title};
pub use eltorito::{BootEntry, ElTorito};
pub use iso9660::inspect;
pub use reader::MemberReader;

/// Bytes in one logical sector. Only 2048-byte images are supported (every
/// CD/DVD/BD image in practice).
pub const SECTOR_SIZE: usize = 2048;

/// Entry ceiling for one image (200,000 desktop / 50,000 Android). Linux
/// install DVDs hold tens of thousands of files; each entry costs roughly
/// 100 bytes plus its name.
#[cfg(any(target_os = "android", target_os = "ios"))]
pub const MAX_DISC_ENTRIES: usize = 50_000;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const MAX_DISC_ENTRIES: usize = 200_000;

/// Deepest folder nesting kept (the same cap as archives).
pub const MAX_DISC_DEPTH: usize = 32;

/// Most directory and continuation-area bytes read while walking one image
/// (64 MiB Android / 256 MiB desktop). Bounds the work a hostile image can
/// ask for, whatever its directories claim.
#[cfg(any(target_os = "android", target_os = "ios"))]
pub const MAX_DISC_METADATA_BYTES: u64 = 64 * 1024 * 1024;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const MAX_DISC_METADATA_BYTES: u64 = 256 * 1024 * 1024;

/// Most extents one multi-extent file may have (a 64 GiB file needs 17).
pub const MAX_EXTENTS_PER_FILE: usize = 1024;

/// The files of one image may claim at most this many times the image's
/// own size in total (plus [`CLAIM_SLACK_BYTES`]). Hard links legitimately
/// share extents, but thousands of entries pointing at one big extent are
/// an extraction bomb.
pub const MAX_CLAIM_RATIO: u64 = 8;
/// Grace on top of [`MAX_CLAIM_RATIO`] so tiny images with a few shared
/// extents are never refused.
pub const CLAIM_SLACK_BYTES: u64 = 64 * 1024 * 1024;

/// Most System Use continuation areas (`CE`) followed for one record.
pub const MAX_CONTINUATIONS: usize = 8;

/// Longest Rock Ridge name kept, in bytes (Linux allows 255).
pub const MAX_RR_NAME_BYTES: usize = 1024;

/// Where an image's sectors come from.
pub trait SectorSource {
    /// Image length in bytes. Only whole sectors are addressable; a partial
    /// trailing sector is ignored.
    fn byte_len(&self) -> u64;

    /// Fills `buf` (a whole number of sectors) starting at sector `lba`.
    /// Callers in this crate never ask past [`SectorSource::sector_count`].
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()>;

    /// Whole sectors in the image.
    fn sector_count(&self) -> u64 {
        self.byte_len() / SECTOR_SIZE as u64
    }
}

impl<S: SectorSource + ?Sized> SectorSource for &mut S {
    fn byte_len(&self) -> u64 {
        (**self).byte_len()
    }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        (**self).read_sectors(lba, buf)
    }
}

/// An image held in memory (tests, and small images already in RAM).
pub struct MemSource<B: AsRef<[u8]>>(pub B);

impl<B: AsRef<[u8]>> SectorSource for MemSource<B> {
    fn byte_len(&self) -> u64 {
        self.0.as_ref().len() as u64
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        let data = self.0.as_ref();
        let start = lba
            .checked_mul(SECTOR_SIZE as u64)
            .and_then(|s| usize::try_from(s).ok());
        let range = start.and_then(|s| Some(s..s.checked_add(buf.len())?));
        match range.and_then(|r| data.get(r)) {
            Some(src) if buf.len().is_multiple_of(SECTOR_SIZE) => {
                buf.copy_from_slice(src);
                Ok(())
            }
            _ => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sector read past the end of the image",
            )),
        }
    }
}

/// Resource limits for one inspection. [`DiscLimits::default`] gives the
/// platform caps above; tests shrink them.
#[derive(Debug, Clone, Copy)]
pub struct DiscLimits {
    pub max_entries: usize,
    pub max_depth: usize,
    pub max_metadata_bytes: u64,
    pub max_extents_per_file: usize,
    pub max_claim_ratio: u64,
    pub claim_slack_bytes: u64,
    pub max_continuations: usize,
}

impl Default for DiscLimits {
    fn default() -> Self {
        Self {
            max_entries: MAX_DISC_ENTRIES,
            max_depth: MAX_DISC_DEPTH,
            max_metadata_bytes: MAX_DISC_METADATA_BYTES,
            max_extents_per_file: MAX_EXTENTS_PER_FILE,
            max_claim_ratio: MAX_CLAIM_RATIO,
            claim_slack_bytes: CLAIM_SLACK_BYTES,
            max_continuations: MAX_CONTINUATIONS,
        }
    }
}

/// Why an image could not be read. Never carries a member name.
#[derive(Debug)]
pub enum DiscError {
    /// The sector source failed (vault locked, cancelled, damaged page).
    Io(io::Error),
    /// No ISO 9660 primary volume descriptor.
    NotADisc,
    /// A UDF disc with no ISO 9660 bridge (not supported yet).
    UdfOnly,
    /// Logical block size other than 2048.
    UnsupportedBlockSize(u16),
    /// A structure the image needs is broken.
    Malformed(&'static str),
    /// More entries than [`DiscLimits::max_entries`].
    TooManyEntries,
    /// More directory data than [`DiscLimits::max_metadata_bytes`].
    TooMuchMetadata,
    /// The files claim far more bytes than the image holds.
    ClaimsTooMuchData,
    /// The member cannot be read as plain bytes (e.g. zisofs-compressed).
    Unsupported(&'static str),
}

impl fmt::Display for DiscError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::NotADisc => f.write_str("This is not an ISO 9660 disc image."),
            Self::UdfOnly => f.write_str("UDF-only disc images are not supported yet."),
            Self::UnsupportedBlockSize(n) => {
                write!(f, "Unsupported disc block size ({n} bytes).")
            }
            Self::Malformed(what) => write!(f, "Damaged disc image: {what}."),
            Self::TooManyEntries => f.write_str("This disc image has too many files."),
            Self::TooMuchMetadata => {
                f.write_str("This disc image's folders are larger than the safe limit.")
            }
            Self::ClaimsTooMuchData => f.write_str(
                "This disc image's files claim far more data than the image holds (possible disc bomb).",
            ),
            Self::Unsupported(what) => write!(f, "Not supported: {what}."),
        }
    }
}

impl std::error::Error for DiscError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for DiscError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Which directory tree the entries came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tree {
    /// Plain ISO 9660 names (upper case, 8.3 or level 2/3 long names).
    Iso9660,
    /// Joliet (UCS-2) names from the supplementary volume descriptor.
    Joliet,
    /// Rock Ridge (POSIX) names on the primary tree.
    RockRidge,
}

/// What the image contains besides the plain ISO 9660 tree.
#[derive(Debug, Clone, Default)]
pub struct Flavors {
    /// Joliet level (1–3) when a Joliet descriptor is present.
    pub joliet: Option<u8>,
    pub rock_ridge: bool,
    /// UDF volume recognition sequence present (a UDF bridge disc).
    pub udf: bool,
    pub el_torito: Option<ElTorito>,
}

/// Volume descriptor text and dates. Text has control and invisible
/// characters replaced, so it is safe to display.
#[derive(Debug, Clone, Default)]
pub struct VolumeInfo {
    pub volume_id: String,
    pub system_id: String,
    pub volume_set_id: String,
    pub publisher_id: String,
    pub preparer_id: String,
    pub application_id: String,
    /// Unix seconds.
    pub created: Option<i64>,
    pub modified: Option<i64>,
    /// Volume size the descriptor claims, in sectors (not trusted for
    /// bounds; the image's real size is).
    pub volume_space_sectors: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Dir,
    File,
}

/// One run of sectors holding file data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub lba: u64,
    /// Bytes (not sectors).
    pub len: u64,
}

/// One file or folder. `entries[0]` is the root (empty name, parent 0).
#[derive(Debug, Clone)]
pub struct DiscEntry {
    /// Decoded but unsanitized name of this node.
    pub name: String,
    /// Index of the parent folder in [`DiscImage::entries`].
    pub parent: usize,
    pub kind: EntryKind,
    /// File size in bytes (0 for folders).
    pub size: u64,
    /// File data, in order. Every extent lies inside the image.
    pub extents: Vec<Extent>,
    /// Recording date, Unix seconds.
    pub modified: Option<i64>,
    /// The ISO "existence" (hidden) flag, or Rock Ridge's `rr_moved`.
    pub hidden: bool,
    /// Rock Ridge `ZF`: data is zisofs-compressed and cannot be read raw.
    pub zisofs: bool,
    /// Folder depth: 0 for the root, 1 for its children.
    pub depth: usize,
}

/// Entries left out of [`DiscImage::entries`], by reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Skipped {
    pub symlinks: usize,
    pub special: usize,
    /// Broken records, bad multi-extent chains, too many extents.
    pub malformed: usize,
    /// Directories already visited (a loop or a shared directory extent).
    pub loops: usize,
    pub too_deep: usize,
    /// Extents that reach past the end of the image.
    pub out_of_range: usize,
    /// Interleaved files and associated (resource fork) files.
    pub unsupported: usize,
}

impl Skipped {
    pub fn total(&self) -> usize {
        self.symlinks
            + self.special
            + self.malformed
            + self.loops
            + self.too_deep
            + self.out_of_range
            + self.unsupported
    }
}

/// The result of [`inspect`]: volume info and the whole file tree.
#[derive(Debug, Clone)]
pub struct DiscImage {
    pub volume: VolumeInfo,
    pub flavors: Flavors,
    pub tree: Tree,
    pub entries: Vec<DiscEntry>,
    pub skipped: Skipped,
    /// Sum of all file sizes.
    pub claimed_bytes: u64,
    /// Image length in bytes, as the source reported it.
    pub image_bytes: u64,
}

impl DiscImage {
    /// Name segments from the root down to `index` (empty for the root or
    /// an unknown index). A parent always comes before its child in
    /// `entries`, so the walk always ends.
    pub fn path_segments(&self, index: usize) -> Vec<&str> {
        let mut out = Vec::new();
        let mut at = index;
        while at != 0 {
            let Some(entry) = self.entries.get(at) else {
                return Vec::new();
            };
            if entry.parent >= at {
                return Vec::new();
            }
            out.push(entry.name.as_str());
            at = entry.parent;
        }
        out.reverse();
        out
    }

    /// Indexes of the direct children of folder `index`.
    pub fn children(&self, index: usize) -> impl Iterator<Item = usize> + '_ {
        self.entries
            .iter()
            .enumerate()
            .skip(1)
            .filter(move |(_, e)| e.parent == index)
            .map(|(i, _)| i)
    }
}
