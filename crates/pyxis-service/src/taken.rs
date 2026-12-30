//! Finds out when a photo or video was taken, from the notes that the camera
//! made in the file: EXIF in JPEG, PNG, WebP, TIFF (and the raw formats built
//! on it), HEIC and AVIF; the header of MP4 and QuickTime.
//!
//! The file may come from anywhere (Vault Law 14), so whatever it claims is
//! checked, and at most [`MAX_BYTES`] in [`MAX_READS`] pieces are read of it.
//! A file that is not understood has no date; it is never a reason to refuse
//! it. Only the two date fields leave this module, and the notes, which may
//! say where the photo was taken, are wiped.

use crate::archive::reader::VaultEntryReader;
use crate::contain::EndProgress;
use crate::errors::AppError;
use crate::{AppService, media};
use pyxis_core::container::{EntryDates, EntryKind, Taken};
use pyxis_core::problem::Problem;
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::sync::atomic::Ordering;
use zeroize::Zeroizing;

const MAX_READS: usize = 4096;
const MAX_BYTES: usize = 1024 * 1024;
/// The notes on what is where in a HEIC file, or in a video of Apple's.
const MAX_META_BYTES: u64 = 256 * 1024;
/// Chunks, segments or boxes looked at in one row.
const MAX_PARTS: usize = 256;

const EXIF_IFD: u16 = 0x8769;
/// The tag of a date and that of its offset from UTC: when the picture was
/// taken, and when it was made digital. Not the date of the last edit (0x0132).
const DATE_TAGS: [(u16, u16); 2] = [(0x9003, 0x9011), (0x9004, 0x9012)];

/// From 1904, where the time of MP4 and QuickTime starts, to 1970.
const SECONDS_TO_1970: i64 = 2_082_844_800;
/// When an iPhone took a video, with the offset from UTC.
const APPLE_DATE: &[u8] = b"com.apple.quicktime.creationdate";

/// When the photo or video in `file` was taken, if it says so. Leaves the
/// position somewhere in the file.
pub fn when_taken<R: Read + Seek>(file: &mut R) -> Option<Taken> {
    let len = file.seek(SeekFrom::End(0)).ok()?;
    let mut file = Pieces {
        file,
        len,
        reads: MAX_READS,
        bytes: MAX_BYTES,
    };
    let head = file.read(0, 12)?;
    match &head[..] {
        [0xFF, 0xD8, ..] => jpeg(&mut file),
        [0x89, b'P', b'N', b'G', ..] => png(&mut file),
        [b'I', b'I', 42, 0, ..] | [b'M', b'M', 0, 42, ..] => tiff(&mut file, 0),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P'] => webp(&mut file),
        [_, _, _, _, kind @ ..] => match &kind[..4] {
            b"ftyp" | b"moov" | b"mdat" | b"wide" | b"free" | b"skip" => boxes(&mut file),
            _ => None,
        },
        _ => None,
    }
}

/// What [`AppService::find_dates`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FoundDates {
    /// Photos and videos of which the vault did not know when they were taken.
    pub looked_at: u32,
    pub found: u32,
}

impl AppService {
    /// Looks up when the photos and videos were taken that came into the vault
    /// before it noted that. Only what stands at the start or end of a file is
    /// decrypted. Not for a vault on a server: each file would be downloaded.
    pub fn find_dates(&self) -> Result<FoundDates, AppError> {
        self.ensure_not_rekeying()?;
        let session = self.current_session().ok_or_else(AppError::locked)?;
        session.require_mutable()?;
        session.require_local()?;
        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let _progress = EndProgress(self);
        let mut files = session.container_list()?;
        files.retain(|e| {
            e.kind == EntryKind::File
                && e.dates.taken.is_none()
                && matches!(media::kind_of(&e.name), "image" | "video")
        });
        let total = files.len() as u64;
        let mut dates = Vec::new();
        for (i, entry) in files.iter().enumerate() {
            if i % 32 == 0 {
                let label = format!("Looking for dates… {i}/{total}");
                self.emit_progress_items(label, i as u64, total);
            }
            let mut file = VaultEntryReader::new(
                session.clone(),
                entry.id,
                entry.size,
                cancel.clone(),
                Default::default(),
            );
            if let Some(room) = session.payload_per_page() {
                file = file.with_page_window(room as usize);
            }
            // A damaged file has no date: finding damage is what Check is for.
            let taken = when_taken(&mut file);
            if session.closed.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            if cancel.load(Ordering::SeqCst) {
                return Err(AppError::kind(Problem::Cancelled));
            }
            if taken.is_some() {
                let found = EntryDates {
                    modified: None,
                    taken,
                };
                dates.push((entry.id, found));
            }
        }
        let found = session.container_fill_in_dates(&dates)?;
        Ok(FoundDates {
            looked_at: files.len() as u32,
            found: found as u32,
        })
    }
}

/// A file read in small pieces, and not without end.
struct Pieces<'a, R> {
    file: &'a mut R,
    len: u64,
    reads: usize,
    bytes: usize,
}

impl<R: Read + Seek> Pieces<'_, R> {
    /// Exactly `len` bytes from `at`.
    fn read(&mut self, at: u64, len: usize) -> Option<Zeroizing<Vec<u8>>> {
        if at.checked_add(len as u64)? > self.len {
            return None;
        }
        self.reads = self.reads.checked_sub(1)?;
        self.bytes = self.bytes.checked_sub(len)?;
        self.file.seek(SeekFrom::Start(at)).ok()?;
        let mut piece = Zeroizing::new(vec![0; len]);
        self.file.read_exact(&mut piece).ok()?;
        Some(piece)
    }

    fn read_all(&mut self, part: &Range<u64>) -> Option<Zeroizing<Vec<u8>>> {
        let len = part.end.checked_sub(part.start)?;
        self.read(part.start, usize::try_from(len).ok()?)
    }
}

fn jpeg<R: Read + Seek>(file: &mut Pieces<'_, R>) -> Option<Taken> {
    let mut at = 2;
    for _ in 0..MAX_PARTS {
        let head = file.read(at, 10)?;
        match head[..2] {
            // A fill byte.
            [0xFF, 0xFF] => {
                at += 1;
                continue;
            }
            [0xFF, 0xE1] if head[4..] == *b"Exif\0\0" => return tiff(file, at + 10),
            // The picture itself: the notes are before it.
            [0xFF, 0xDA | 0xD9] => return None,
            [0xFF, _] => {}
            _ => return None,
        }
        at += 2 + u64::from(u16::from_be_bytes([head[2], head[3]]).max(2));
    }
    None
}

fn png<R: Read + Seek>(file: &mut Pieces<'_, R>) -> Option<Taken> {
    let mut at = 8;
    for _ in 0..MAX_PARTS {
        let head = file.read(at, 8)?;
        if head[4..] == *b"eXIf" {
            return tiff(file, at + 8);
        }
        at += 12 + number(&head[..4]);
    }
    None
}

fn webp<R: Read + Seek>(file: &mut Pieces<'_, R>) -> Option<Taken> {
    let mut at = 12;
    for _ in 0..MAX_PARTS {
        let head = file.read(at, 8)?;
        if head[..4] == *b"EXIF" {
            // Some programs write the start of a JPEG segment here too.
            let has_prefix = file.read(at + 8, 6)?[..] == *b"Exif\0\0";
            return tiff(file, at + if has_prefix { 14 } else { 8 });
        }
        let len = u64::from(u32::from_le_bytes(head[4..].try_into().ok()?));
        at += 8 + len + len % 2;
    }
    None
}

/// EXIF is a TIFF file. The places in it count from its start, `base`.
fn tiff<R: Read + Seek>(file: &mut Pieces<'_, R>, base: u64) -> Option<Taken> {
    let head = file.read(base, 8)?;
    let is_little = match &head[..4] {
        [b'I', b'I', 42, 0] => true,
        [b'M', b'M', 0, 42] => false,
        _ => return None,
    };
    let u16_at = |bytes: &[u8], at: usize| {
        let two = [bytes[at], bytes[at + 1]];
        if is_little {
            u16::from_le_bytes(two)
        } else {
            u16::from_be_bytes(two)
        }
    };
    let u32_at = |bytes: &[u8], at: usize| {
        let (a, b) = (u16_at(bytes, at), u16_at(bytes, at + 2));
        let (low, high) = if is_little { (a, b) } else { (b, a) };
        u64::from(high) << 16 | u64::from(low)
    };
    // The 12 bytes of each field of a directory: tag, type, count, value.
    let directory = |file: &mut Pieces<'_, R>, at: u64| {
        let count = u16_at(&file.read(base + at, 2)?, 0);
        file.read(base + at + 2, usize::from(count) * 12)
    };
    let find = |fields: &[u8], tag: u16| {
        let (fields, _) = fields.as_chunks::<12>();
        fields.iter().find(|f| u16_at(&f[..], 0) == tag).copied()
    };

    let first = directory(file, u32_at(&head, 4))?;
    let exif = directory(file, u32_at(&find(&first, EXIF_IFD)?, 8))?;
    let text = |file: &mut Pieces<'_, R>, tag: u16| {
        let field = find(&exif, tag)?;
        let len = u32_at(&field, 4);
        match len {
            // Up to 4 bytes stand in the place of their position.
            0..=4 => Some(Zeroizing::new(field[8..8 + len as usize].to_vec())),
            5..=64 => file.read(base + u32_at(&field, 8), len as usize),
            _ => None,
        }
    };
    DATE_TAGS.into_iter().find_map(|(date, offset)| {
        let local = clock(&text(file, date)?)?;
        let offset_minutes = text(file, offset).and_then(|t| offset_from_utc(&t));
        Some(Taken {
            local,
            offset_minutes,
        })
    })
}

/// HEIC, AVIF, MP4 and QuickTime: boxes in boxes.
fn boxes<R: Read + Seek>(file: &mut Pieces<'_, R>) -> Option<Taken> {
    let all = 0..file.len;
    let mut moov = None;
    let mut meta = None;
    each_box(file, all, |_, kind, inner| {
        match &kind {
            b"moov" => moov = Some(inner),
            b"meta" => meta = Some(inner),
            _ => {}
        }
        moov.is_none()
    });
    match (moov, meta) {
        (Some(moov), _) => video(file, moov),
        (_, Some(meta)) => {
            let at = exif_item(file, meta)?;
            // Before the notes stands how much is in front of them.
            let skip = number(&file.read(at, 4)?);
            tiff(file, at + 4 + skip)
        }
        _ => None,
    }
}

/// Calls `f` with the type and the inside of each box, until it says no.
fn each_box<R: Read + Seek>(
    file: &mut Pieces<'_, R>,
    outer: Range<u64>,
    mut f: impl FnMut(&mut Pieces<'_, R>, [u8; 4], Range<u64>) -> bool,
) {
    let mut at = outer.start;
    for _ in 0..MAX_PARTS {
        if outer.end.checked_sub(at).is_none_or(|left| left < 8) {
            return;
        }
        let Some(head) = file.read(at, 8) else { return };
        let (head_len, len) = match number(&head[..4]) {
            0 => (8, outer.end - at),
            1 => match file.read(at + 8, 8) {
                Some(long) => (16, number(&long)),
                None => return,
            },
            len => (8, len),
        };
        let end = at.checked_add(len).filter(|&end| end <= outer.end);
        let Some(end) = end.filter(|_| len >= head_len) else {
            return;
        };
        let kind = [head[4], head[5], head[6], head[7]];
        if !f(file, kind, at + head_len..end) || end == outer.end {
            return;
        }
        at = end;
    }
}

fn video<R: Read + Seek>(file: &mut Pieces<'_, R>, moov: Range<u64>) -> Option<Taken> {
    let mut made = None;
    let mut by_apple = None;
    each_box(file, moov, |file, kind, inner| {
        match &kind {
            b"mvhd" => made = movie_date(file, inner.start),
            b"meta" => by_apple = apple_date(file, inner),
            _ => {}
        }
        true
    });
    by_apple.or(made)
}

/// When the video was made, in UTC. Where the camera was is not in there.
fn movie_date<R: Read + Seek>(file: &mut Pieces<'_, R>, at: u64) -> Option<Taken> {
    let head = file.read(at, 12)?;
    let secs = match head[0] {
        0 => number(&head[4..8]),
        1 => number(&head[4..12]),
        _ => return None,
    };
    // Cameras without a clock write 0. No video is older than 1970.
    let local = i64::try_from(secs).ok()?.checked_sub(SECONDS_TO_1970)?;
    (local > 0).then_some(Taken {
        local,
        offset_minutes: Some(0),
    })
}

/// The date in the `meta` box of an iPhone video: `keys` has the names, and
/// `ilst` the values, each in a box named after the place of its key.
fn apple_date<R: Read + Seek>(file: &mut Pieces<'_, R>, meta: Range<u64>) -> Option<Taken> {
    if meta.end - meta.start > MAX_META_BYTES {
        return None;
    }
    let mut keys = None;
    let mut values = None;
    each_box(file, meta, |_, kind, inner| {
        match &kind {
            b"keys" => keys = Some(inner),
            b"ilst" => values = Some(inner),
            _ => {}
        }
        true
    });
    let keys = file.read_all(&keys?)?;
    let mut rest = Fields(keys.get(8..)?);
    let mut place = 0u32;
    loop {
        place = place.checked_add(1)?;
        let len = usize::try_from(rest.number(4)?).ok()?;
        let name = rest.take(len.checked_sub(4)?)?;
        if name.get(4..) == Some(APPLE_DATE) {
            break;
        }
    }
    let mut value = None;
    each_box(file, values?, |_, kind, inner| {
        if u32::from_be_bytes(kind) == place {
            value = Some(inner);
        }
        value.is_none()
    });
    // A `data` box: its size and name, the type of the value, the language.
    let value = file.read_all(&value?)?;
    let text = value.get(16..)?;
    Some(Taken {
        local: clock(text)?,
        offset_minutes: offset_from_utc(text.get(19..)?),
    })
}

/// Where the EXIF notes of a HEIC or AVIF picture are.
fn exif_item<R: Read + Seek>(file: &mut Pieces<'_, R>, meta: Range<u64>) -> Option<u64> {
    if meta.end - meta.start > MAX_META_BYTES {
        return None;
    }
    let mut names = None;
    let mut places = None;
    // Its version and flags stand before the boxes in it.
    each_box(file, meta.start + 4..meta.end, |_, kind, inner| {
        match &kind {
            b"iinf" => names = Some(inner),
            b"iloc" => places = Some(inner),
            _ => {}
        }
        true
    });
    let names = file.read_all(&names?)?;
    let places = file.read_all(&places?)?;
    place_of_item(&places, exif_item_id(&names)?)
}

/// How many pixels the largest picture in a HEIC or AVIF file has, by what the
/// file says. 0 if it says nothing: no decoder can do anything with it then.
pub(crate) fn heif_pixels(data: &[u8]) -> u64 {
    let len = data.len() as u64;
    let mut file = Pieces {
        file: &mut std::io::Cursor::new(data),
        len,
        reads: MAX_READS,
        bytes: MAX_BYTES,
    };
    let mut most = 0;
    each_box(&mut file, 0..len, |file, kind, meta| {
        if kind != *b"meta" || meta.end - meta.start < 4 {
            return true;
        }
        each_box(file, meta.start + 4..meta.end, |file, kind, iprp| {
            if kind != *b"iprp" {
                return true;
            }
            each_box(file, iprp, |file, kind, ipco| {
                if kind != *b"ipco" {
                    return true;
                }
                each_box(file, ipco, |file, kind, size| {
                    if kind == *b"ispe"
                        && let Some(size) = file.read(size.start, 12)
                    {
                        most = most.max(number(&size[4..8]) * number(&size[8..12]));
                    }
                    true
                });
                true
            });
            true
        });
        true
    });
    most
}

fn exif_item_id(iinf: &[u8]) -> Option<u64> {
    let mut rest = Fields(iinf);
    let version = rest.number(4)? >> 24;
    let count = rest.number(if version == 0 { 2 } else { 4 })?;
    for _ in 0..count {
        let len = usize::try_from(rest.number(4)?).ok()?;
        let mut item = Fields(rest.take(len.checked_sub(4)?)?);
        if item.take(4)? != b"infe" {
            return None;
        }
        let version = item.number(4)? >> 24;
        let id = item.number(if version == 3 { 4 } else { 2 })?;
        // Older versions do not say what an item is.
        if version >= 2 && item.take(2).is_some() && item.take(4) == Some(b"Exif") {
            return Some(id);
        }
    }
    None
}

fn place_of_item(iloc: &[u8], id: u64) -> Option<u64> {
    let mut rest = Fields(iloc);
    let version = rest.number(4)? >> 24;
    let sizes = rest.number(2)?;
    let size = |shift: u32| (sizes >> shift & 0xF) as usize;
    let (offset, length, base, index) = (size(12), size(8), size(4), size(0));
    let index = if version == 0 { 0 } else { index };
    let id_len = if version < 2 { 2 } else { 4 };
    let count = rest.number(id_len)?;
    for _ in 0..count {
        let is_it = rest.number(id_len)? == id;
        // 0: the place is one in the file.
        let method = if version == 0 {
            0
        } else {
            rest.number(2)? & 0xF
        };
        rest.take(2)?;
        let start = rest.number(base)?;
        let parts = rest.number(2)?;
        let mut first = None;
        for _ in 0..parts {
            rest.take(index)?;
            let at = rest.number(offset)?;
            rest.take(length)?;
            first = first.or(Some(at));
        }
        if is_it {
            return start.checked_add(first?).filter(|_| method == 0);
        }
    }
    None
}

/// Fields one after the other.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (field, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(field)
    }

    /// Up to 8 bytes, 0 if there are none.
    fn number(&mut self, len: usize) -> Option<u64> {
        (len <= 8).then(|| self.take(len).map(number))?
    }
}

fn number(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |n, &byte| n << 8 | u64::from(byte))
}

/// Seconds from 1970 to `2026:12:30 18:05:09`, whatever stands between the
/// numbers.
fn clock(text: &[u8]) -> Option<i64> {
    let text = text.get(..19)?;
    let part = |at: Range<usize>| {
        text[at].iter().try_fold(0, |n, c| {
            let digit = c.is_ascii_digit().then(|| i64::from(c - b'0'))?;
            Some(n * 10 + digit)
        })
    };
    let (year, month, day) = (part(0..4)?, part(5..7)?, part(8..10)?);
    let (hour, minute, second) = (part(11..13)?, part(14..16)?, part(17..19)?);
    let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 => 28 + i64::from(is_leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    let is_date = year >= 1 && (1..=days).contains(&day);
    if !is_date || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // A year that starts in March has its leap day at the end.
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 719_469;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Minutes in `+02:00`, `-0330` or `Z`.
fn offset_from_utc(text: &[u8]) -> Option<i16> {
    let (sign, rest) = text.split_first()?;
    let sign = match sign {
        b'+' => 1,
        b'-' => -1,
        b'Z' => return Some(0),
        _ => return None,
    };
    let mut digits = rest.iter().filter(|&&c| c != b':');
    let mut two = || {
        let mut digit = || digits.next().filter(|c| c.is_ascii_digit());
        Some(i16::from(digit()? - b'0') * 10 + i16::from(digit()? - b'0'))
    };
    let (hours, minutes) = (two()?, two()?);
    (hours <= 18 && minutes < 60).then_some(sign * (hours * 60 + minutes))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Cursor;

    /// 2026-07-01 12:34:56.
    const NOON: i64 = 1_782_909_296;

    fn find(file: &[u8]) -> Option<Taken> {
        when_taken(&mut Cursor::new(file))
    }

    fn taken(local: i64, offset_minutes: Option<i16>) -> Option<Taken> {
        Some(Taken {
            local,
            offset_minutes,
        })
    }

    /// Notes with a date, and maybe an offset, in either byte order.
    pub(crate) fn exif(is_little: bool, date: &str, offset: Option<&str>) -> Vec<u8> {
        let n16 = |n: u16| {
            if is_little {
                n.to_le_bytes()
            } else {
                n.to_be_bytes()
            }
        };
        let n32 = |n: u32| {
            if is_little {
                n.to_le_bytes()
            } else {
                n.to_be_bytes()
            }
        };
        let mut out = if is_little { b"II" } else { b"MM" }.to_vec();
        out.extend(n16(42));
        out.extend(n32(8));
        // The first directory: one field that says where the second is.
        out.extend([n16(1), n16(EXIF_IFD), n16(4)].concat());
        out.extend([n32(1), n32(26), n32(0)].concat());
        let texts: Vec<_> = [(0x9003, Some(date)), (0x9011, offset)]
            .into_iter()
            .filter_map(|(tag, text)| Some((tag, format!("{}\0", text?))))
            .collect();
        out.extend(n16(texts.len() as u16));
        let mut at = 26 + 2 + 12 * texts.len() as u32 + 4;
        for (tag, text) in &texts {
            out.extend([n16(*tag), n16(2)].concat());
            out.extend([n32(text.len() as u32), n32(at)].concat());
            at += text.len() as u32;
        }
        out.extend(n32(0));
        texts.iter().for_each(|(_, text)| out.extend(text.bytes()));
        out
    }

    fn noon() -> Vec<u8> {
        exif(true, "2026:07:01 12:34:56", Some("+02:00"))
    }

    pub(crate) fn jpeg_with(exif: &[u8]) -> Vec<u8> {
        let mut out = b"\xFF\xD8\xFF\xE0\0\x04ab\xFF\xFF\xE1".to_vec();
        out.extend((exif.len() as u16 + 8).to_be_bytes());
        out.extend(b"Exif\0\0");
        out.extend(exif);
        out.extend(b"\xFF\xDA\0\x02picture\xFF\xD9");
        out
    }

    fn a_box(kind: &[u8; 4], inner: &[&[u8]]) -> Vec<u8> {
        let inner = inner.concat();
        let len = (inner.len() as u32 + 8).to_be_bytes();
        [&len[..], kind, &inner].concat()
    }

    /// The boxes that say how large a picture is, and no picture.
    pub(crate) fn heif_of(width: u32, height: u32) -> Vec<u8> {
        let size = |w: u32, h: u32| a_box(b"ispe", &[&[0; 4], &w.to_be_bytes(), &h.to_be_bytes()]);
        // The tiles, the picture, and the preview.
        let sizes = [size(512, 512), size(width, height), size(320, 240)].concat();
        let iprp = a_box(b"iprp", &[&a_box(b"ipco", &[&sizes])]);
        [
            a_box(b"ftyp", &[b"heic\0\0\0\0mif1heic"]),
            a_box(b"meta", &[&[0; 4], &iprp]),
        ]
        .concat()
    }

    #[test]
    fn the_size_of_a_heif_picture_is_that_of_the_largest() {
        assert_eq!(heif_pixels(&heif_of(4032, 3024)), 4032 * 3024);
        let huge = u64::from(u32::MAX) * u64::from(u32::MAX);
        assert_eq!(heif_pixels(&heif_of(u32::MAX, u32::MAX)), huge);
        assert_eq!(heif_pixels(b"no picture"), 0);
        for len in 0..heif_of(9, 9).len() {
            assert!(heif_pixels(&heif_of(9, 9)[..len]) <= 512 * 512);
        }
    }

    fn heic_with(exif: &[u8]) -> Vec<u8> {
        let build = |at: u32| {
            let item = |id: u16, kind: &[u8; 4]| {
                a_box(
                    b"infe",
                    &[&[2, 0, 0, 0], &id.to_be_bytes(), &[0, 0], kind, b"\0"],
                )
            };
            let iinf = a_box(
                b"iinf",
                &[&[0; 4], &[0, 2], &item(1, b"hvc1"), &item(2, b"Exif")],
            );
            let place = |id: u8, at: u32| {
                let len = exif.len() as u32 + 10;
                [
                    &[0, id, 0, 0, 0, 0, 0, 1][..],
                    &at.to_be_bytes(),
                    &len.to_be_bytes(),
                ]
                .concat()
            };
            let head: &[u8] = &[1, 0, 0, 0, 0x44, 0, 0, 2];
            let iloc = a_box(b"iloc", &[head, &place(1, 0), &place(2, at)]);
            [
                a_box(b"ftyp", &[b"heic\0\0\0\0mif1"]),
                a_box(b"meta", &[&[0; 4], &iinf, &iloc]),
            ]
            .concat()
        };
        let at = build(0).len() as u32 + 8;
        let mdat = a_box(b"mdat", &[&[0, 0, 0, 6], b"Exif\0\0", exif]);
        [build(at), mdat].concat()
    }

    fn mvhd(secs: i64) -> Vec<u8> {
        let secs = (secs + SECONDS_TO_1970) as u32;
        a_box(b"mvhd", &[&[0; 4], &secs.to_be_bytes(), &[0; 92]])
    }

    fn iphone_video() -> Vec<u8> {
        let name = |name: &[u8]| a_box(b"mdta", &[name]);
        let data = |text: &[u8]| a_box(b"data", &[&[0, 0, 0, 1, 0, 0, 0, 0], text]);
        let keys = [name(b"com.apple.quicktime.make"), name(APPLE_DATE)].concat();
        let values = [
            a_box(&[0, 0, 0, 1], &[&data(b"Apple")]),
            a_box(&[0, 0, 0, 2], &[&data(b"2026-07-01T12:34:56-0330")]),
        ];
        let keys = a_box(b"keys", &[&[0, 0, 0, 0, 0, 0, 0, 2], &keys]);
        let meta = a_box(b"meta", &[&keys, &a_box(b"ilst", &[&values.concat()])]);
        let long = [&[0, 0, 0, 1][..], b"mdat", &24u64.to_be_bytes(), &[7; 8]].concat();
        [
            a_box(b"ftyp", &[b"qt  \0\0\0\0qt  "]),
            long,
            a_box(b"moov", &[&mvhd(5), &a_box(b"trak", &[&[0; 40]]), &meta]),
        ]
        .concat()
    }

    fn samples() -> Vec<Vec<u8>> {
        let exif = noon();
        let len = exif.len() as u32;
        let png = [
            &b"\x89PNG\r\n\x1a\n\0\0\0\x01IHDRx1234"[..],
            &len.to_be_bytes(),
            b"eXIf",
            &exif,
            b"1234",
        ];
        let webp = |prefix: &[u8]| {
            let len = (len + prefix.len() as u32).to_le_bytes();
            let head = b"RIFF\0\0\0\0WEBPVP8 \x03\0\0\0abc\0EXIF";
            [head, &len[..], prefix, &exif].concat()
        };
        vec![
            exif.clone(),
            jpeg_with(&exif),
            png.concat(),
            webp(b""),
            webp(b"Exif\0\0"),
            heic_with(&exif),
        ]
    }

    #[test]
    fn finds_the_date_in_every_format() {
        for (i, file) in samples().iter().enumerate() {
            assert_eq!(find(file), taken(NOON, Some(120)), "sample {i}");
        }
        let other_order = exif(false, "2026:07:01 12:34:56", None);
        assert_eq!(find(&jpeg_with(&other_order)), taken(NOON, None));

        assert_eq!(find(&iphone_video()), taken(NOON, Some(-210)));
        let ftyp = a_box(b"ftyp", &[b"isom\0\0\0\0isom"]);
        let mp4 = |secs| [&ftyp[..], &a_box(b"moov", &[&mvhd(secs)])].concat();
        assert_eq!(find(&mp4(NOON)), taken(NOON, Some(0)));
        assert_eq!(
            find(&mp4(-SECONDS_TO_1970)),
            None,
            "a camera without a clock"
        );
        assert_eq!(find(&mp4(-1)), None);
    }

    #[test]
    fn reads_only_dates_that_exist() {
        let clock = |text: &str| clock(text.as_bytes());
        assert_eq!(clock("1970:01:01 00:00:00"), Some(0));
        assert_eq!(clock("2026-07-01T12:34:56"), Some(NOON));
        assert_eq!(clock("2000:02:29 23:59:59"), Some(951_868_799));
        assert_eq!(clock("2000:03:01 00:00:00"), Some(951_868_800));
        assert_eq!(clock("0001:01:01 00:00:00"), Some(-62_135_596_800));
        assert_eq!(clock("9999:12:31 23:59:59"), Some(253_402_300_799));
        for wrong in [
            "0000:00:00 00:00:00",
            "1900:02:29 00:00:00",
            "2026:13:01 00:00:00",
            "2026:04:31 00:00:00",
            "2026:07:01 24:00:00",
            "    :  :     :  :  ",
            "2026:07:01 12:34",
            "",
        ] {
            assert_eq!(clock(wrong), None, "{wrong}");
        }
        let offset = |text: &str| offset_from_utc(text.as_bytes());
        assert_eq!(offset("+05:45\0"), Some(345));
        assert_eq!(offset("-0330"), Some(-210));
        assert_eq!(offset("Z"), Some(0));
        for wrong in ["", "+", "+1", "+99:00", "+01:60", "02:00", "   :  "] {
            assert_eq!(offset(wrong), None, "{wrong}");
        }
        let blank = exif(true, "    :  :     :  :  ", Some("+02:00"));
        assert_eq!(find(&blank), None);
    }

    #[test]
    fn finds_the_dates_of_files_that_are_in_the_vault() {
        let (_dir, service) = crate::exif::tests::setup_service();
        let session = service.current_session().unwrap();
        let photo = jpeg_with(&noon());
        for (name, data) in [
            ("photo.jpg", &photo[..]),
            ("film.mov", &iphone_video()),
            ("no date.jpg", b"\xFF\xD8\xFF\xD9 and nothing else"),
            ("letter.txt", &photo),
        ] {
            let mut reader = Cursor::new(data);
            session
                .container_add_from_reader(name, data.len() as u64, &mut reader)
                .unwrap();
        }
        let look = |looked_at, found| {
            assert_eq!(
                service.find_dates().unwrap(),
                FoundDates { looked_at, found }
            );
        };
        look(3, 2);
        look(1, 0);
        for entry in session.container_list().unwrap() {
            let want = match entry.name.as_str() {
                "photo.jpg" => taken(NOON, Some(120)),
                "film.mov" => taken(NOON, Some(-210)),
                _ => None,
            };
            assert_eq!(entry.dates.taken, want, "{}", entry.name);
        }
        service.lock();
        assert_eq!(service.find_dates().unwrap_err().code, "vault-locked");
    }

    /// A file that is as slow and as misleading as it can be.
    struct Counting<'a>(Cursor<&'a [u8]>, usize);

    impl Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.read(buf)?;
            self.1 += n;
            Ok(n)
        }
    }

    impl Seek for Counting<'_> {
        fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
            self.0.seek(to)
        }
    }

    #[test]
    fn a_large_file_is_not_read() {
        let mut file = a_box(b"ftyp", &[b"isom\0\0\0\0isom"]);
        for _ in 0..100_000 {
            file.extend(a_box(b"free", &[&[0; 8]]));
        }
        let mut endless = vec![0xFF; 3_000_000];
        endless[1] = 0xD8;
        for file in [file, endless] {
            let mut file = Counting(Cursor::new(&file), 0);
            assert_eq!(when_taken(&mut file), None);
            assert!(file.1 <= 10_000, "{}", file.1);
        }
    }

    /// Something like one of the files above, damaged.
    pub(crate) fn camera_like() -> impl Strategy<Value = Vec<u8>> {
        let mut files = samples();
        files.push(iphone_video());
        (
            prop::sample::select(files),
            prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..6),
            prop::option::of(any::<prop::sample::Index>()),
        )
            .prop_map(|(mut file, changes, cut)| {
                for (at, byte) in changes {
                    let at = at.index(file.len());
                    file[at] = byte;
                }
                if let Some(cut) = cut {
                    file.truncate(cut.index(file.len()));
                }
                file
            })
    }
}
