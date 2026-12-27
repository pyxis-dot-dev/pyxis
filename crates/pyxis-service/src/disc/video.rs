//! Playing video straight from an open disc: a single file, or a DVD title
//! put together from its VOB files (`pyxis_disc::open_title`). Nothing is
//! extracted; the player reads decrypted bytes from RAM, page by page.

use super::{
    ActiveDisc, DiscMemberReader, VaultSectorSource, disc_error, file_entry, get_active_disc,
    io_error,
};
use crate::archive::reader::VaultEntryReader;
use crate::errors::AppError;
use crate::{AppService, Session, video};
use pyxis_core::problem::Problem;
use pyxis_core::vault::EntryId;
use pyxis_disc::{DiscError, DvdVideo, MemberReader};
use serde::Serialize;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use zeroize::Zeroizing;

/// The DVD-Video titles of an open disc.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscDvd {
    pub titles: Vec<DiscDvdTitle>,
    /// CSS-scrambled: the titles are listed but cannot be played.
    pub copy_protected: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscDvdTitle {
    pub seconds: u32,
    pub chapters: usize,
    pub bytes: u64,
}

impl From<&DvdVideo> for DiscDvd {
    fn from(v: &DvdVideo) -> Self {
        Self {
            titles: v
                .titles
                .iter()
                .map(|t| DiscDvdTitle {
                    seconds: t.seconds,
                    chapters: t.chapters,
                    bytes: t.bytes,
                })
                .collect(),
            copy_protected: v.scrambled,
        }
    }
}

/// What to play from the open disc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscVideoItem {
    /// The file with this member index.
    Member(usize),
    /// Position in [`DiscDvd::titles`].
    Title(usize),
}

/// An open video stream. No `Debug`: it reads decrypted bytes.
pub struct DiscVideoStream {
    pub session: Arc<Session>,
    /// The disc image's own vault entry; playback problems are noted on it.
    pub disc_id: EntryId,
    pub reader: DiscMemberReader,
}

impl AppService {
    /// Opens a video of the disc behind `token` for the in-memory player.
    /// Why it failed is also noted for `video_problem(<disc entry id>)`.
    pub fn open_disc_video(
        &self,
        token: &str,
        item: DiscVideoItem,
    ) -> Result<DiscVideoStream, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        let disc = get_active_disc(&session, token)?;
        crate::guard(&session.video_problems).remove(&disc.entry_id);
        match open(&session, &disc, item) {
            Ok(reader) => Ok(DiscVideoStream {
                disc_id: disc.entry_id,
                session,
                reader,
            }),
            Err((code, error)) => {
                if !session.closed.load(Ordering::SeqCst) {
                    crate::guard(&session.video_problems).insert(disc.entry_id, code);
                }
                Err(error)
            }
        }
    }
}

type Refused = (&'static str, AppError);

fn open(
    session: &Arc<Session>,
    disc: &ActiveDisc,
    item: DiscVideoItem,
) -> Result<DiscMemberReader, Refused> {
    let failed = |e| {
        let e = disc_error(e);
        (video::read_problem(&e), e)
    };
    match item {
        DiscVideoItem::Title(index) => {
            let found = disc
                .dvd
                .as_ref()
                .and_then(|d| Some((d, d.titles.get(index)?)));
            let Some((dvd, title)) = found else {
                let missing = AppError::with(Problem::NotFound, "No such title on this disc.");
                return Err(("unsupported", missing));
            };
            if dvd.scrambled {
                return Err(refused("copy-protected"));
            }
            let mut reader =
                pyxis_disc::open_title(page_source(session, disc), title).map_err(failed)?;
            video::refuse_text(reader.len(), |start, len| peek(&mut reader, start, len))
                .map_err(refused)?;
            rewind(reader).map_err(failed)
        }
        DiscVideoItem::Member(index) => {
            let entry = file_entry(disc, index).map_err(|e| ("unsupported", e))?;
            if video::video_mime(&entry.name).is_none() {
                return Err(refused("unsupported"));
            }
            let mut reader =
                MemberReader::new(page_source(session, disc), entry).map_err(failed)?;
            let total = reader.len();
            video::validate_container(&entry.name, total, |start, len| {
                peek(&mut reader, start, len)
            })
            .map_err(refused)?;
            rewind(reader).map_err(failed)
        }
    }
}

fn refused(code: &'static str) -> Refused {
    if code == Problem::Unreachable.code() {
        return (code, AppError::kind(Problem::Unreachable));
    }
    let message = match code {
        "copy-protected" => "This DVD is copy-protected (CSS) and cannot be played.",
        "damaged" => "The disc image could not be read.",
        _ => "The player cannot play this file.",
    };
    (code, AppError::with(Problem::InvalidInput, message))
}

fn peek(
    reader: &mut DiscMemberReader,
    start: u64,
    len: u64,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    read_part(reader, start, len).map_err(|e| video::read_problem(&io_error(&e)))
}

fn rewind(mut reader: DiscMemberReader) -> Result<DiscMemberReader, DiscError> {
    reader.seek(SeekFrom::Start(0))?;
    Ok(reader)
}

fn read_part(
    reader: &mut DiscMemberReader,
    start: u64,
    len: u64,
) -> io::Result<Zeroizing<Vec<u8>>> {
    reader.seek(SeekFrom::Start(start))?;
    let mut out = Zeroizing::new(Vec::with_capacity(len as usize));
    reader.take(len).read_to_end(&mut out)?;
    Ok(out)
}

/// A source that keeps one decrypted vault page: a player reads in order,
/// in small pieces.
fn page_source(session: &Arc<Session>, disc: &ActiveDisc) -> VaultSectorSource {
    let reader = VaultEntryReader::new(
        Arc::clone(session),
        disc.entry_id,
        disc.size,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
    );
    VaultSectorSource::new(match session.payload_per_page() {
        Some(room) => reader.with_page_window(room as usize),
        None => reader,
    })
}
