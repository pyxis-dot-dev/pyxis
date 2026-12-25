//! DVD-Video titles: which sectors of a disc make up each film.
//!
//! A DVD splits a film over `VIDEO_TS/VTS_nn_1.VOB` … `VTS_nn_9.VOB`, and a
//! run of VOBs can hold several films. `VTS_nn_0.IFO` says which sector
//! ranges ("cells") belong to which title, in play order. This module reads
//! those tables and turns one title into a single MPEG program stream that
//! is read straight from the image: nothing is joined or copied first.
//!
//! Timestamps inside a title may jump back to zero from one cell to the
//! next. A player that sees that cannot seek or show a length, so
//! [`open_title`] moves the PTS/DTS of each such cell to follow the one
//! before it. That and the choice of sectors are the only changes.
//!
//! The tables are as untrusted as the rest of the image: every offset is
//! bounds-checked, every sector range must lie inside the title set's VOBs,
//! and the bytes read, the cells kept and the sectors walked are capped.
//!
//! CSS-scrambled discs are detected ([`is_scrambled`]) so the caller can say
//! so. They are never descrambled.

use crate::{DiscError, DiscImage, EntryKind, Extent, MAX_CLAIM_RATIO, MemberReader};
use crate::{SECTOR_SIZE, SectorSource};
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Most titles listed for one disc (the DVD-Video limit).
pub const MAX_DVD_TITLES: usize = 99;
/// Most cells kept for one title.
const MAX_CELLS: usize = 1024;
/// Largest IFO table read, and most IFO bytes read for one disc.
const MAX_TABLE_BYTES: u64 = 1024 * 1024;
const MAX_IFO_BYTES: u64 = 32 * 1024 * 1024;
/// Most video units followed through interleaved cells in one title.
const MAX_INTERLEAVED_UNITS: usize = 16_384;

/// Ticks per second of every MPEG timestamp here.
const CLOCK: u64 = 90_000;
/// PTS and DTS are 33-bit counters.
const PTS_MASK: u64 = (1 << 33) - 1;
/// Two cells whose clocks meet this closely are one continuous recording.
const SEAM_TICKS: u64 = CLOCK / 2;
/// Longest a single cell can plausibly run.
const MAX_CELL_TICKS: u64 = 24 * 3600 * CLOCK;

/// One run of sectors, counted from the start of the title set's VOBs.
#[derive(Debug, Clone, Copy)]
struct Cell {
    first: u32,
    /// Included.
    last: u32,
    /// Where the cell's last video unit starts (its end time is in there).
    last_unit: u32,
    ticks: u64,
    /// The range also holds units of other angles or versions.
    interleaved: bool,
}

impl Cell {
    fn sectors(&self) -> u64 {
        u64::from(self.last - self.first) + 1
    }
}

/// One title (a film, an episode, an extra) of a DVD-Video disc.
#[derive(Debug, Clone)]
pub struct DvdTitle {
    /// Playing time as the disc states it.
    pub seconds: u32,
    pub chapters: usize,
    /// Bytes its sector ranges cover.
    pub bytes: u64,
    cells: Vec<Cell>,
    /// The title set's VOB files, joined in order.
    vobs: Arc<Vec<Extent>>,
}

/// The DVD-Video part of a disc.
#[derive(Debug, Clone)]
pub struct DvdVideo {
    /// In disc order. Never empty.
    pub titles: Vec<DvdTitle>,
    /// The longest title holds CSS-scrambled sectors.
    pub scrambled: bool,
}

/// Finds the DVD-Video titles of `img`, or `None` if it has none that can
/// be read. A broken table only loses its own title set; the error is for
/// the sector source itself failing.
pub fn dvd_video<S: SectorSource>(
    src: &mut S,
    img: &DiscImage,
) -> Result<Option<DvdVideo>, DiscError> {
    let Some(video_ts) = child(img, 0, EntryKind::Dir, "VIDEO_TS") else {
        return Ok(None);
    };
    let file = |name: &str| child(img, video_ts, EntryKind::File, name);
    let mut budget = MAX_IFO_BYTES;
    let mut titles = Vec::new();
    for set in 1..=99 {
        let vobs: Vec<Extent> = (1..=9)
            .map_while(|part| file(&format!("VTS_{set:02}_{part}.VOB")))
            .flat_map(|i| img.entries[i].extents.iter().copied())
            .collect();
        if vobs.is_empty() {
            continue;
        }
        let vobs = Arc::new(vobs);
        // The .BUP is the disc's own backup copy of the .IFO.
        for ext in ["IFO", "BUP"] {
            let Some(ifo) = file(&format!("VTS_{set:02}_0.{ext}")) else {
                continue;
            };
            let Ok(mut reader) = MemberReader::new(&mut *src, &img.entries[ifo]) else {
                continue;
            };
            let found = title_set(&mut reader, &vobs, img.image_bytes, &mut budget)?;
            if !found.is_empty() {
                titles.extend(found);
                break;
            }
        }
        if titles.len() >= MAX_DVD_TITLES {
            titles.truncate(MAX_DVD_TITLES);
            break;
        }
    }
    let Some(longest) = titles.iter().max_by_key(|t| t.seconds) else {
        return Ok(None);
    };
    let scrambled = title_is_scrambled(src, longest)?;
    Ok(Some(DvdVideo { titles, scrambled }))
}

/// `title` as one continuous MPEG program stream.
pub fn open_title<S: SectorSource>(
    mut src: S,
    title: &DvdTitle,
) -> Result<MemberReader<S>, DiscError> {
    let mut extents: Vec<Extent> = Vec::new();
    let mut shifts: Vec<u64> = Vec::new();
    let mut push = |first: u32, last: u32, shift: u64| -> Result<(), DiscError> {
        for e in map_sectors(&title.vobs, first, last)
            .ok_or(DiscError::Malformed("title outside its VOB files"))?
        {
            match (extents.last_mut(), shifts.last()) {
                (Some(prev), Some(&s))
                    if s == shift && prev.lba + prev.len / SECTOR_SIZE as u64 == e.lba =>
                {
                    prev.len += e.len;
                }
                _ => {
                    extents.push(e);
                    shifts.push(shift);
                }
            }
        }
        Ok(())
    };

    let mut shift = 0u64;
    let mut prev_end: Option<u64> = None;
    let mut units_left = MAX_INTERLEAVED_UNITS;
    for cell in &title.cells {
        let head = nav_at(&mut src, &title.vobs, cell.first)?;
        let start = match (&head, prev_end) {
            (Some(nav), _) => u64::from(nav.start),
            // No navigation pack to read the clock from: assume it goes on.
            (None, prev) => prev.unwrap_or(0),
        };
        if let Some(prev) = prev_end
            && start.abs_diff(prev) > SEAM_TICKS
        {
            shift = shift.wrapping_add(prev).wrapping_sub(start) & PTS_MASK;
        }
        let end = nav_at(&mut src, &title.vobs, cell.last_unit)?
            .map(|nav| u64::from(nav.end))
            .filter(|&end| end > start && end - start <= MAX_CELL_TICKS)
            .unwrap_or(start + cell.ticks);
        prev_end = Some(end);

        if !cell.interleaved {
            push(cell.first, cell.last, shift)?;
            continue;
        }
        // Units of other angles sit between this cell's units; each unit
        // says where the next one of the same angle is.
        let mut at = cell.first;
        let mut nav = head;
        loop {
            let Some(n) = nav.filter(|_| units_left > 0) else {
                push(at, cell.last, shift)?;
                break;
            };
            units_left -= 1;
            push(at, at.saturating_add(n.unit_last).min(cell.last), shift)?;
            let next = n.next.and_then(|d| at.checked_add(d));
            match (next, n.next) {
                (Some(next), Some(d)) if d > n.unit_last && next <= cell.last => at = next,
                _ => break,
            }
            nav = nav_at(&mut src, &title.vobs, at)?;
        }
    }
    if shifts.iter().all(|&s| s == 0) {
        shifts.clear();
    }
    MemberReader::from_extents(src, extents, shifts)
}

/// Whether any sector in `sectors` is a CSS-scrambled DVD pack. The headers
/// of a scrambled pack stay readable, and two bits in them say it is one.
pub fn is_scrambled(sectors: &[u8]) -> bool {
    sectors.as_chunks::<SECTOR_SIZE>().0.iter().any(|s| {
        let at = pes_start(s);
        at.is_some_and(|at| {
            has_pes_header(s, at) && s.get(at + 6).is_some_and(|flags| flags & 0x30 != 0)
        })
    })
}

/// Moves every PTS and DTS in one DVD sector by `shift` ticks.
pub(crate) fn shift_timestamps(sector: &mut [u8], shift: u64) {
    let Some(mut at) = pes_start(sector) else {
        return;
    };
    while let Some(len) = be16(sector, at + 4) {
        if !sector[at..].starts_with(&[0, 0, 1]) {
            return;
        }
        if has_pes_header(sector, at) {
            let present = sector.get(at + 7).map_or(0, |b| b >> 6);
            if present & 0b10 != 0 {
                shift_stamp(sector, at + 9, shift);
            }
            if present == 0b11 {
                shift_stamp(sector, at + 14, shift);
            }
        }
        at += 6 + usize::from(len);
    }
}

/// Offset of the first packet in an MPEG-2 pack that starts `sector`.
fn pes_start(sector: &[u8]) -> Option<usize> {
    let head = sector.get(..14)?;
    (head.starts_with(&[0, 0, 1, 0xBA]) && head[4] & 0xC0 == 0x40)
        .then(|| 14 + usize::from(head[13] & 7))
}

/// Is the packet at `at` an MPEG-2 video, audio or private-stream-1 packet
/// (the ones with timestamps and scrambling bits)?
fn has_pes_header(sector: &[u8], at: usize) -> bool {
    matches!(
        sector.get(at..at + 7),
        Some([0, 0, 1, 0xBD | 0xC0..=0xEF, _, _, flags]) if flags & 0xC0 == 0x80
    )
}

/// A 33-bit timestamp is spread over 5 bytes with marker bits in between.
fn shift_stamp(sector: &mut [u8], at: usize, shift: u64) {
    let Some(b) = sector.get_mut(at..at + 5) else {
        return;
    };
    let v = (u64::from(b[0] >> 1 & 7) << 30)
        | (u64::from(b[1]) << 22)
        | (u64::from(b[2] >> 1) << 15)
        | (u64::from(b[3]) << 7)
        | u64::from(b[4] >> 1);
    let v = v.wrapping_add(shift) & PTS_MASK;
    b[0] = (b[0] & 0xF1) | ((v >> 30) as u8 & 7) << 1;
    b[1] = (v >> 22) as u8;
    b[2] = (b[2] & 1) | ((v >> 15) as u8) << 1;
    b[3] = (v >> 7) as u8;
    b[4] = (b[4] & 1) | (v as u8) << 1;
}

/// What a navigation pack (the first sector of every video unit) says.
struct Nav {
    /// Clock at the start and end of this unit.
    start: u32,
    end: u32,
    /// Last sector of this unit, counted from its first.
    unit_last: u32,
    /// Where the next unit of the same angle starts, counted the same way.
    next: Option<u32>,
}

fn nav_at<S: SectorSource>(
    src: &mut S,
    vobs: &[Extent],
    sector: u32,
) -> Result<Option<Nav>, DiscError> {
    let Some(at) = map_sectors(vobs, sector, sector).and_then(|e| e.first().copied()) else {
        return Ok(None);
    };
    let mut buf = Zeroizing::new([0u8; SECTOR_SIZE]);
    src.read_sectors(at.lba, &mut *buf)?;
    Ok(parse_nav(&buf[..]))
}

fn parse_nav(s: &[u8]) -> Option<Nav> {
    // Two private packets at fixed places: presentation control (PCI, its
    // data from 0x2D) and data search (DSI, from 0x407).
    let is_nav = s.starts_with(&[0, 0, 1, 0xBA])
        && s.get(0x26..0x2D)? == [0, 0, 1, 0xBF, 0x03, 0xD4, 0]
        && s.get(0x400..0x407)? == [0, 0, 1, 0xBF, 0x03, 0xFA, 1];
    if !is_nav {
        return None;
    }
    let next = be32(s, 0x541)? & 0x3FFF_FFFF;
    Some(Nav {
        start: be32(s, 0x39)?,
        end: be32(s, 0x3D)?,
        unit_last: be32(s, 0x40F)?,
        next: (next != 0 && next != 0x3FFF_FFFF).then_some(next),
    })
}

/// The titles in one `VTS_nn_0.IFO`.
fn title_set<R: Read + Seek>(
    ifo: &mut R,
    vobs: &Arc<Vec<Extent>>,
    image_bytes: u64,
    budget: &mut u64,
) -> Result<Vec<DvdTitle>, DiscError> {
    let Some(head) = read_ifo(ifo, 0, SECTOR_SIZE as u64, budget)? else {
        return Ok(Vec::new());
    };
    if !head.starts_with(b"DVDVIDEO-VTS") {
        return Ok(Vec::new());
    }
    // Which chapters each title has, and the program chains (cell lists)
    // those chapters are in.
    let (Some(title_table), Some(chains)) = (
        read_table(ifo, be32(&head, 0xC8), budget)?,
        read_table(ifo, be32(&head, 0xCC), budget)?,
    ) else {
        return Ok(Vec::new());
    };
    let count = usize::from(be16(&title_table, 0).unwrap_or(0)).min(MAX_DVD_TITLES);
    Ok((0..count)
        .filter_map(|i| {
            let chapters = title_chapters(&title_table, i)?;
            title(&chains, &chapters, vobs, image_bytes)
        })
        .collect())
}

/// The program chain number of every chapter of title `i`.
fn title_chapters(table: &[u8], i: usize) -> Option<Vec<usize>> {
    let count = usize::from(be16(table, 0)?);
    let from = be32(table, 8 + 4 * i)? as usize;
    let to = if i + 1 < count {
        be32(table, 12 + 4 * i)? as usize
    } else {
        table.len()
    };
    let chapters: Vec<usize> = table
        .get(from..to.min(table.len()))?
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| usize::from(u16::from_be_bytes([c[0], c[1]])))
        .filter(|&chain| chain != 0)
        .collect();
    (!chapters.is_empty()).then_some(chapters)
}

fn title(
    chains: &[u8],
    chapters: &[usize],
    vobs: &Arc<Vec<Extent>>,
    image_bytes: u64,
) -> Option<DvdTitle> {
    let mut seen: Vec<usize> = Vec::new();
    let mut cells = Vec::new();
    let mut ticks = 0u64;
    for &number in chapters {
        if seen.contains(&number) {
            continue;
        }
        seen.push(number);
        let at = be32(chains, 8 * number + 4)? as usize;
        let chain = chains.get(at..)?;
        ticks += dvd_time(chain.get(4..8)?);
        cells.extend(chain_cells(chain)?);
        if cells.len() > MAX_CELLS {
            return None;
        }
    }
    let sectors: u64 = cells.iter().map(Cell::sectors).sum();
    let bytes = sectors * SECTOR_SIZE as u64;
    let inside = cells
        .iter()
        .all(|c| map_sectors(vobs, c.first, c.last).is_some());
    if cells.is_empty() || !inside || bytes > image_bytes.saturating_mul(MAX_CLAIM_RATIO) {
        return None;
    }
    Some(DvdTitle {
        seconds: u32::try_from(ticks / CLOCK).ok()?,
        chapters: chapters.len(),
        bytes,
        cells,
        vobs: Arc::clone(vobs),
    })
}

/// The cells of one program chain, first angle only.
fn chain_cells(chain: &[u8]) -> Option<Vec<Cell>> {
    let count = usize::from(*chain.get(3)?);
    let table = usize::from(be16(chain, 0xE8)?);
    if count == 0 || table == 0 {
        return Some(Vec::new());
    }
    let table = chain.get(table..table + 24 * count)?;
    let mut cells = Vec::with_capacity(count);
    for c in table.as_chunks::<24>().0 {
        // Angle blocks list the same scene once per angle: 1 marks the first.
        let (position, kind) = (c[0] >> 6, c[0] >> 4 & 3);
        if kind == 1 && position > 1 {
            continue;
        }
        let (first, last) = (be32(c, 8)?, be32(c, 20)?);
        if last < first {
            return None;
        }
        cells.push(Cell {
            first,
            last,
            last_unit: be32(c, 16)?.clamp(first, last),
            ticks: dvd_time(&c[4..8]),
            interleaved: c[0] & 4 != 0,
        });
    }
    Some(cells)
}

/// `hh mm ss ff` in packed decimal; the top bits of `ff` give the rate.
fn dvd_time(b: &[u8]) -> u64 {
    let digits = |v: u8| u64::from(v >> 4) * 10 + u64::from(v & 15);
    let frame = if b[3] >> 6 == 1 { 3600 } else { 3003 };
    (digits(b[0]) * 3600 + digits(b[1]) * 60 + digits(b[2])) * CLOCK + digits(b[3] & 0x3F) * frame
}

/// Samples the title in a few places: the first minutes are often an
/// unscrambled logo or warning.
fn title_is_scrambled<S: SectorSource>(src: &mut S, title: &DvdTitle) -> Result<bool, DiscError> {
    const SPOTS: u64 = 4;
    const SECTORS: u32 = 32;
    let total: u64 = title.cells.iter().map(Cell::sectors).sum();
    let mut buf = Zeroizing::new(vec![0u8; SECTORS as usize * SECTOR_SIZE]);
    for spot in 0..SPOTS {
        let mut skip = total * spot / SPOTS;
        let Some(cell) = title.cells.iter().find(|c| {
            let here = skip < c.sectors();
            if !here {
                skip -= c.sectors();
            }
            here
        }) else {
            continue;
        };
        let first = cell.first + skip as u32;
        let last = cell.last.min(first.saturating_add(SECTORS - 1));
        for e in map_sectors(&title.vobs, first, last).unwrap_or_default() {
            let part = &mut buf[..e.len as usize];
            src.read_sectors(e.lba, part)?;
            if is_scrambled(part) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Where sectors `first..=last` of the joined VOB files are in the image.
fn map_sectors(vobs: &[Extent], first: u32, last: u32) -> Option<Vec<Extent>> {
    let (first, end) = (u64::from(first), u64::from(last) + 1);
    let mut out = Vec::new();
    let mut at = 0u64;
    for v in vobs {
        let count = v.len.div_ceil(SECTOR_SIZE as u64);
        let (from, to) = (first.max(at), end.min(at + count));
        if from < to {
            out.push(Extent {
                lba: v.lba + (from - at),
                len: (to - from) * SECTOR_SIZE as u64,
            });
        }
        at += count;
    }
    (first < end && end <= at).then_some(out)
}

/// The table at IFO sector `sector`; its own header gives its length.
fn read_table<R: Read + Seek>(
    ifo: &mut R,
    sector: Option<u32>,
    budget: &mut u64,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(sector) = sector.filter(|&s| s != 0) else {
        return Ok(None);
    };
    let at = u64::from(sector) * SECTOR_SIZE as u64;
    let Some(head) = read_ifo(ifo, at, 8, budget)? else {
        return Ok(None);
    };
    let len = be32(&head, 4).map_or(0, |last| u64::from(last) + 1);
    if !(8..=MAX_TABLE_BYTES).contains(&len) {
        return Ok(None);
    }
    read_ifo(ifo, at, len, budget)
}

/// Up to `len` bytes at `at`; `None` past the end or over the budget.
fn read_ifo<R: Read + Seek>(
    ifo: &mut R,
    at: u64,
    len: u64,
    budget: &mut u64,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(left) = budget.checked_sub(len) else {
        return Ok(None);
    };
    *budget = left;
    ifo.seek(SeekFrom::Start(at))?;
    let mut out = Zeroizing::new(Vec::with_capacity(len as usize));
    ifo.take(len).read_to_end(&mut out)?;
    Ok((!out.is_empty()).then_some(out))
}

/// The child of folder `parent` called `name`, whatever its letter case.
fn child(img: &DiscImage, parent: usize, kind: EntryKind, name: &str) -> Option<usize> {
    img.children(parent).find(|&i| {
        let e = &img.entries[i];
        e.kind == kind && e.name.eq_ignore_ascii_case(name)
    })
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
