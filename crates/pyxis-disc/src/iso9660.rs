//! ISO 9660 volume descriptors and the directory walk (with Joliet and Rock
//! Ridge). See ECMA-119 for the layout; offsets below are ECMA-119's,
//! counted from 0.

use crate::eltorito::{EL_TORITO_ID, ElTorito, parse_catalog};
use crate::susp::{self, RrInfo};
use crate::text::{
    byte, descriptor_date, iso_name, joliet_name, label_latin1, label_ucs2, le16, le32, record_date,
};
use crate::{
    DiscEntry, DiscError, DiscImage, DiscLimits, EntryKind, Extent, Flavors, SECTOR_SIZE,
    SectorSource, Skipped, Tree, VolumeInfo,
};
use std::collections::{HashSet, VecDeque};
use zeroize::Zeroizing;

/// Volume descriptors start at sector 16 (after the 32 KiB system area).
const FIRST_DESCRIPTOR: u64 = 16;
/// Most descriptor-area sectors scanned (ISO set plus UDF recognition).
const MAX_DESCRIPTORS: u64 = 64;
const ROOT_RECORD: usize = 156;
/// The smallest directory record: 33 fixed bytes and a 1-byte identifier.
const MIN_RECORD: usize = 34;

const FLAG_HIDDEN: u8 = 0x01;
const FLAG_DIR: u8 = 0x02;
const FLAG_ASSOCIATED: u8 = 0x04;
const FLAG_MULTI_EXTENT: u8 = 0x80;

#[derive(Clone, Copy)]
struct Root {
    lba: u64,
    len: u64,
}

fn root_of(descriptor: &[u8]) -> Result<Root, DiscError> {
    let rec = &descriptor[ROOT_RECORD..ROOT_RECORD + 34];
    if usize::from(rec[0]) < MIN_RECORD {
        return Err(DiscError::Malformed("root directory record"));
    }
    Ok(Root {
        lba: u64::from(le32(rec, 2)) + u64::from(rec[1]),
        len: u64::from(le32(rec, 10)),
    })
}

fn volume_info(d: &[u8]) -> VolumeInfo {
    VolumeInfo {
        system_id: label_latin1(&d[8..40]),
        volume_id: label_latin1(&d[40..72]),
        volume_space_sectors: le32(d, 80),
        volume_set_id: label_latin1(&d[190..318]),
        publisher_id: label_latin1(&d[318..446]),
        preparer_id: label_latin1(&d[446..574]),
        application_id: label_latin1(&d[574..702]),
        created: descriptor_date(&d[813..830]),
        modified: descriptor_date(&d[830..847]),
    }
}

/// Joliet level from a supplementary descriptor's escape sequences.
fn joliet_level(d: &[u8]) -> Option<u8> {
    let esc = &d[88..120];
    esc.windows(3).find_map(|w| match w {
        b"%/@" => Some(1),
        b"%/C" => Some(2),
        b"%/E" => Some(3),
        _ => None,
    })
}

struct Joliet {
    level: u8,
    label: String,
    root: Root,
}

/// Reads an image's descriptors and walks its file tree.
///
/// Rock Ridge names are preferred when the primary tree has them, then
/// Joliet, then plain ISO 9660. Symlinks, devices, broken records, loops
/// and out-of-range extents are left out and counted in
/// [`DiscImage::skipped`]; exceeding a [`DiscLimits`] cap is an error.
pub fn inspect<S: SectorSource + ?Sized>(
    src: &mut S,
    limits: &DiscLimits,
) -> Result<DiscImage, DiscError> {
    let sectors = src.sector_count();
    let image_bytes = src.byte_len();
    let mut sector = Zeroizing::new(vec![0u8; SECTOR_SIZE]);

    let mut primary: Option<(VolumeInfo, Root)> = None;
    let mut joliet: Option<Joliet> = None;
    let mut boot_catalog: Option<u32> = None;
    let mut udf = false;
    for lba in FIRST_DESCRIPTOR..(FIRST_DESCRIPTOR + MAX_DESCRIPTORS).min(sectors) {
        src.read_sectors(lba, &mut sector)?;
        match &sector[1..6] {
            b"CD001" => match sector[0] {
                0 if boot_catalog.is_none()
                    && sector[7..7 + EL_TORITO_ID.len()] == *EL_TORITO_ID =>
                {
                    boot_catalog = Some(le32(&sector, 71));
                }
                1 if primary.is_none() => {
                    let block = le16(&sector, 128);
                    if usize::from(block) != SECTOR_SIZE {
                        return Err(DiscError::UnsupportedBlockSize(block));
                    }
                    primary = Some((volume_info(&sector), root_of(&sector)?));
                }
                2 if joliet.is_none() && usize::from(le16(&sector, 128)) == SECTOR_SIZE => {
                    if let (Some(level), Ok(root)) = (joliet_level(&sector), root_of(&sector)) {
                        joliet = Some(Joliet {
                            level,
                            label: label_ucs2(&sector[40..72]),
                            root,
                        });
                    }
                }
                // 255 is the set terminator: a UDF recognition sequence may
                // still follow, so keep scanning.
                _ => {}
            },
            b"BEA01" | b"BOOT2" | b"CDW02" => {}
            b"NSR02" | b"NSR03" => udf = true,
            _ => break,
        }
    }

    let Some((mut volume, primary_root)) = primary else {
        return Err(if udf {
            DiscError::UdfOnly
        } else {
            DiscError::NotADisc
        });
    };

    let el_torito = match boot_catalog {
        Some(lba) if u64::from(lba) < sectors => {
            src.read_sectors(u64::from(lba), &mut sector)?;
            Some(parse_catalog(lba, &sector))
        }
        Some(lba) => Some(ElTorito {
            catalog_lba: lba,
            ..ElTorito::default()
        }),
        None => None,
    };

    let mut walker = Walker {
        src,
        limits,
        sectors,
        image_bytes,
        tree: Tree::Iso9660,
        sp_skip: 0,
        metadata_bytes: 0,
        visited: HashSet::new(),
        entries: Vec::new(),
        skipped: Skipped::default(),
        claimed: 0,
        queue: VecDeque::new(),
    };

    let rock_ridge = walker.detect_rock_ridge(primary_root)?;
    let root = match (rock_ridge, &joliet) {
        (Some(skip), _) => {
            walker.tree = Tree::RockRidge;
            walker.sp_skip = usize::from(skip);
            primary_root
        }
        (None, Some(j)) => {
            walker.tree = Tree::Joliet;
            j.root
        }
        (None, None) => primary_root,
    };
    // The Joliet label keeps its case ("Holiday", not "HOLIDAY"), whichever
    // tree the names come from.
    if let Some(j) = joliet.as_ref().filter(|j| !j.label.is_empty()) {
        volume.volume_id = j.label.clone();
    }
    walker.walk(root)?;

    Ok(DiscImage {
        volume,
        flavors: Flavors {
            joliet: joliet.map(|j| j.level),
            rock_ridge: rock_ridge.is_some(),
            udf,
            el_torito,
        },
        tree: walker.tree,
        entries: walker.entries,
        skipped: walker.skipped,
        claimed_bytes: walker.claimed,
        image_bytes,
    })
}

struct Job {
    index: usize,
    lba: u64,
    /// `None` for a Rock Ridge child link: read from the directory's `.`.
    len: Option<u64>,
}

/// A multi-extent file whose last record has not been seen yet.
struct Pending {
    ident: Zeroizing<Vec<u8>>,
    entry: DiscEntry,
    out_of_range: bool,
    interleaved: bool,
    too_many_extents: bool,
}

struct Walker<'a, S: SectorSource + ?Sized> {
    src: &'a mut S,
    limits: &'a DiscLimits,
    sectors: u64,
    image_bytes: u64,
    tree: Tree,
    sp_skip: usize,
    metadata_bytes: u64,
    visited: HashSet<u64>,
    entries: Vec<DiscEntry>,
    skipped: Skipped,
    claimed: u64,
    queue: VecDeque<Job>,
}

impl<S: SectorSource + ?Sized> Walker<'_, S> {
    /// Counts directory / continuation bytes against the metadata cap.
    fn charge(&mut self, bytes: usize) -> Result<(), DiscError> {
        self.metadata_bytes = self.metadata_bytes.saturating_add(bytes as u64);
        if self.metadata_bytes > self.limits.max_metadata_bytes {
            return Err(DiscError::TooMuchMetadata);
        }
        Ok(())
    }

    fn read_metadata_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DiscError> {
        self.charge(SECTOR_SIZE)?;
        self.src.read_sectors(lba, buf)?;
        Ok(())
    }

    fn in_range(&self, e: Extent) -> bool {
        e.lba
            .checked_add(e.len.div_ceil(SECTOR_SIZE as u64))
            .is_some_and(|end| end <= self.sectors)
    }

    fn push(&mut self, entry: DiscEntry) -> Result<usize, DiscError> {
        if self.entries.len() >= self.limits.max_entries {
            return Err(DiscError::TooManyEntries);
        }
        self.entries.push(entry);
        Ok(self.entries.len() - 1)
    }

    fn claim(&mut self, bytes: u64) -> Result<(), DiscError> {
        let bound = self
            .image_bytes
            .saturating_mul(self.limits.max_claim_ratio)
            .saturating_add(self.limits.claim_slack_bytes);
        self.claimed = self
            .claimed
            .checked_add(bytes)
            .filter(|&c| c <= bound)
            .ok_or(DiscError::ClaimsTooMuchData)?;
        Ok(())
    }

    /// Reads one record's System Use area into `rr`, following at most
    /// `max_continuations` `CE` areas, each inside one sector.
    fn read_susp(&mut self, area: &[u8], rr: &mut RrInfo) -> Result<(), DiscError> {
        let mut next = susp::scan(area, rr);
        let mut hops = 0;
        let mut buf = Zeroizing::new(vec![0u8; SECTOR_SIZE]);
        while let Some(ce) = next.take() {
            hops += 1;
            let fits = ce.lba < self.sectors
                && ce.offset < SECTOR_SIZE
                && ce.len <= SECTOR_SIZE - ce.offset;
            if hops > self.limits.max_continuations || !fits {
                break;
            }
            self.read_metadata_sector(ce.lba, &mut buf)?;
            next = susp::scan(&buf[ce.offset..ce.offset + ce.len], rr);
        }
        Ok(())
    }

    /// Rock Ridge is in use when the root's `.` record starts SUSP (`SP`)
    /// and announces Rock Ridge. Returns the `SP` skip length.
    fn detect_rock_ridge(&mut self, root: Root) -> Result<Option<u8>, DiscError> {
        if root.len == 0 || root.lba >= self.sectors {
            return Ok(None);
        }
        let mut buf = Zeroizing::new(vec![0u8; SECTOR_SIZE]);
        self.read_metadata_sector(root.lba, &mut buf)?;
        let rlen = usize::from(buf[0]);
        if rlen < MIN_RECORD {
            return Ok(None);
        }
        let fi_len = usize::from(buf[32]);
        let su_start = 33 + fi_len + usize::from(fi_len % 2 == 0);
        if su_start >= rlen {
            return Ok(None);
        }
        let mut rr = RrInfo::default();
        self.read_susp(&buf[su_start..rlen], &mut rr)?;
        Ok(rr.sp_skip.filter(|_| rr.rock_ridge))
    }

    /// The data length a directory's own `.` record gives.
    fn dot_len(&mut self, lba: u64) -> Result<Option<u64>, DiscError> {
        if lba >= self.sectors {
            return Ok(None);
        }
        let mut buf = Zeroizing::new(vec![0u8; SECTOR_SIZE]);
        self.read_metadata_sector(lba, &mut buf)?;
        if usize::from(buf[0]) < MIN_RECORD || buf[32] != 1 || buf[33] != 0 {
            return Ok(None);
        }
        Ok(Some(u64::from(le32(&buf, 10))))
    }

    fn walk(&mut self, root: Root) -> Result<(), DiscError> {
        self.push(DiscEntry {
            name: String::new(),
            parent: 0,
            kind: EntryKind::Dir,
            size: 0,
            extents: Vec::new(),
            modified: None,
            hidden: false,
            zisofs: false,
            depth: 0,
        })?;
        self.visited.insert(root.lba);
        self.queue.push_back(Job {
            index: 0,
            lba: root.lba,
            len: Some(root.len),
        });
        while let Some(job) = self.queue.pop_front() {
            self.walk_dir(job)?;
        }
        Ok(())
    }

    fn walk_dir(&mut self, job: Job) -> Result<(), DiscError> {
        let len = match job.len {
            Some(len) => len,
            None => match self.dot_len(job.lba)? {
                Some(len) => len,
                None => {
                    self.skipped.malformed += 1;
                    return Ok(());
                }
            },
        };
        let count = len.div_ceil(SECTOR_SIZE as u64);
        if !self.in_range(Extent { lba: job.lba, len }) {
            self.skipped.out_of_range += 1;
            return Ok(());
        }
        let depth = self.entries[job.index].depth;
        let mut buf = Zeroizing::new(vec![0u8; SECTOR_SIZE]);
        let mut pending: Option<Pending> = None;
        for i in 0..count {
            self.read_metadata_sector(job.lba + i, &mut buf)?;
            // Records past the directory's length are ignored.
            let limit = (len - i * SECTOR_SIZE as u64).min(SECTOR_SIZE as u64) as usize;
            let mut off = 0;
            while off < limit {
                let rlen = usize::from(buf[off]);
                if rlen == 0 {
                    break; // the rest of this sector is padding
                }
                if rlen < MIN_RECORD || off + rlen > limit {
                    self.skipped.malformed += 1;
                    break;
                }
                let rec = &buf[off..off + rlen];
                off += rlen;
                self.record(job.index, depth, rec, &mut pending)?;
            }
        }
        if pending.is_some() {
            self.skipped.malformed += 1;
        }
        Ok(())
    }

    fn record(
        &mut self,
        parent: usize,
        depth: usize,
        rec: &[u8],
        pending: &mut Option<Pending>,
    ) -> Result<(), DiscError> {
        let fi_len = usize::from(rec[32]);
        let Some(ident) = rec.get(33..33 + fi_len).filter(|id| !id.is_empty()) else {
            self.skipped.malformed += 1;
            return Ok(());
        };
        if fi_len == 1 && ident[0] <= 1 {
            return Ok(()); // `.` and `..`
        }
        let flags = rec[25];
        let lba = u64::from(le32(rec, 2)) + u64::from(rec[1]);
        let data_len = u64::from(le32(rec, 10));
        let child_depth = depth + 1;

        // The next record of a multi-extent file: only its extent matters.
        if let Some(file) = pending.take() {
            if *file.ident == ident && flags & FLAG_DIR == 0 {
                return self.extend_file(file, rec, lba, data_len, child_depth, pending);
            }
            self.skipped.malformed += 1;
        }

        let mut rr = RrInfo::default();
        if self.tree == Tree::RockRidge {
            let su_start = 33 + fi_len + usize::from(fi_len % 2 == 0) + self.sp_skip;
            if let Some(area) = rec.get(su_start..) {
                self.read_susp(area, &mut rr)?;
            }
        }
        if rr.relocated {
            return Ok(()); // listed at the place its `CL` record stands
        }
        if flags & FLAG_ASSOCIATED != 0 {
            self.skipped.unsupported += 1;
            return Ok(());
        }
        if rr.is_symlink() {
            self.skipped.symlinks += 1;
            return Ok(());
        }
        if rr.is_special() {
            self.skipped.special += 1;
            return Ok(());
        }
        let is_dir = flags & FLAG_DIR != 0 || rr.child_link.is_some();
        let name = match self.tree {
            Tree::RockRidge if rr.has_name => {
                if rr.name_too_long {
                    self.skipped.malformed += 1;
                    return Ok(());
                }
                String::from_utf8_lossy(&rr.name).into_owned()
            }
            Tree::Joliet => joliet_name(ident, is_dir),
            _ => iso_name(ident, is_dir),
        };
        let hidden = flags & FLAG_HIDDEN != 0
            || (self.tree == Tree::RockRidge
                && parent == 0
                && is_dir
                && name.eq_ignore_ascii_case("rr_moved"));
        let entry = DiscEntry {
            name,
            parent,
            kind: if is_dir {
                EntryKind::Dir
            } else {
                EntryKind::File
            },
            size: 0,
            extents: Vec::new(),
            modified: record_date(&rec[18..25]),
            hidden,
            zisofs: rr.zisofs,
            depth: child_depth,
        };

        if is_dir {
            if flags & FLAG_MULTI_EXTENT != 0 {
                self.skipped.malformed += 1;
                return Ok(());
            }
            if child_depth > self.limits.max_depth {
                self.skipped.too_deep += 1;
                return Ok(());
            }
            let (dir_lba, dir_len) = match rr.child_link {
                Some(target) => (target, None),
                None => (lba, Some(data_len)),
            };
            if !self.visited.insert(dir_lba) {
                self.skipped.loops += 1;
                return Ok(());
            }
            let index = self.push(entry)?;
            self.queue.push_back(Job {
                index,
                lba: dir_lba,
                len: dir_len,
            });
            return Ok(());
        }

        let file = Pending {
            ident: Zeroizing::new(ident.to_vec()),
            entry,
            out_of_range: false,
            interleaved: false,
            too_many_extents: false,
        };
        self.extend_file(file, rec, lba, data_len, child_depth, pending)
    }

    /// Adds one record's extent to `file`; keeps it pending while the
    /// multi-extent flag is set, else checks and stores it.
    fn extend_file(
        &mut self,
        mut file: Pending,
        rec: &[u8],
        lba: u64,
        data_len: u64,
        child_depth: usize,
        pending: &mut Option<Pending>,
    ) -> Result<(), DiscError> {
        let flags = rec[25];
        file.interleaved |= byte(rec, 26) != 0 || byte(rec, 27) != 0;
        if data_len > 0 {
            let extent = Extent { lba, len: data_len };
            if !self.in_range(extent) {
                file.out_of_range = true;
            } else {
                match file.entry.size.checked_add(data_len) {
                    Some(size) if file.entry.extents.len() < self.limits.max_extents_per_file => {
                        file.entry.size = size;
                        file.entry.extents.push(extent);
                    }
                    _ => file.too_many_extents = true,
                }
            }
        }
        if flags & FLAG_MULTI_EXTENT != 0 {
            *pending = Some(file);
            return Ok(());
        }
        if file.out_of_range {
            self.skipped.out_of_range += 1;
        } else if file.interleaved {
            self.skipped.unsupported += 1;
        } else if file.too_many_extents {
            self.skipped.malformed += 1;
        } else if child_depth > self.limits.max_depth {
            self.skipped.too_deep += 1;
        } else {
            self.claim(file.entry.size)?;
            self.push(file.entry)?;
        }
        Ok(())
    }
}
