//! System Use Sharing Protocol (IEEE P1281) entries and the Rock Ridge
//! (IEEE P1282 / RRIP) fields Pyxis needs. Pure: the walker follows `CE`
//! continuation areas and feeds each area to [`scan`].

use crate::MAX_RR_NAME_BYTES;
use crate::text::{byte, le32};
use zeroize::Zeroizing;

/// POSIX file type bits from a Rock Ridge `PX` mode.
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

/// Extension identifiers an `ER` entry uses for Rock Ridge.
const RRIP_IDS: [&[u8]; 3] = [b"RRIP_1991A", b"IEEE_P1282", b"IEEE_1282"];

/// A pointer to a continuation area: sector, offset in it, length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Continuation {
    pub lba: u64,
    pub offset: usize,
    pub len: usize,
}

/// What one record's System Use entries said.
#[derive(Default)]
pub(crate) struct RrInfo {
    /// `NM` name bytes (all pieces joined), wiped on drop.
    pub name: Zeroizing<Vec<u8>>,
    pub has_name: bool,
    /// The name was longer than [`MAX_RR_NAME_BYTES`].
    pub name_too_long: bool,
    pub mode: Option<u32>,
    pub symlink: bool,
    /// `CL`: this record stands for a directory relocated to this sector.
    pub child_link: Option<u64>,
    /// `RE`: this directory was relocated here; its real place has a `CL`.
    pub relocated: bool,
    /// `ZF`: zisofs-compressed data.
    pub zisofs: bool,
    /// `SP` check bytes and the bytes to skip in every later record.
    pub sp_skip: Option<u8>,
    /// Any sign of Rock Ridge (`RR`, `ER` with an RRIP id, `PX`, `NM`).
    pub rock_ridge: bool,
}

impl RrInfo {
    pub fn is_symlink(&self) -> bool {
        self.symlink || self.mode.is_some_and(|m| m & S_IFMT == S_IFLNK)
    }

    /// FIFO, device or socket (anything that is not a file, folder or link).
    pub fn is_special(&self) -> bool {
        self.mode
            .is_some_and(|m| !matches!(m & S_IFMT, 0 | S_IFDIR | S_IFREG | S_IFLNK))
    }
}

/// Reads the entries of one System Use area into `info`. Returns the `CE`
/// continuation the area points to, if any. Stops at `ST`, at the end, or
/// at the first entry whose length does not fit.
pub(crate) fn scan(area: &[u8], info: &mut RrInfo) -> Option<Continuation> {
    let mut next = None;
    let mut off = 0usize;
    while off + 4 <= area.len() {
        let len = usize::from(area[off + 2]);
        if len < 4 || off + len > area.len() {
            break;
        }
        let e = &area[off..off + len];
        match &e[..2] {
            b"ST" => break,
            b"CE" if len >= 28 => {
                next = Some(Continuation {
                    lba: u64::from(le32(e, 4)),
                    offset: le32(e, 12) as usize,
                    len: le32(e, 20) as usize,
                });
            }
            b"SP" if len >= 7 && e[4] == 0xBE && e[5] == 0xEF => {
                info.sp_skip = Some(e[6]);
            }
            b"RR" => info.rock_ridge = true,
            b"ER" if len >= 8 => {
                let id_len = usize::from(e[4]);
                if let Some(id) = e.get(8..8 + id_len)
                    && RRIP_IDS.contains(&id)
                {
                    info.rock_ridge = true;
                }
            }
            b"PX" if len >= 12 => {
                info.rock_ridge = true;
                info.mode = Some(le32(e, 4));
            }
            b"NM" if len >= 5 => {
                info.rock_ridge = true;
                // CURRENT (`.`) and PARENT (`..`) names are never used.
                if byte(e, 4) & 0b110 == 0 {
                    info.has_name = true;
                    let piece = &e[5..];
                    if info.name.len() + piece.len() > MAX_RR_NAME_BYTES {
                        info.name_too_long = true;
                    } else {
                        info.name.extend_from_slice(piece);
                    }
                }
            }
            b"SL" => info.symlink = true,
            b"CL" if len >= 12 => info.child_link = Some(u64::from(le32(e, 4))),
            b"RE" => info.relocated = true,
            b"ZF" => info.zisofs = true,
            _ => {}
        }
        off += len;
    }
    next
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_reads_names_modes_links_and_stops_cleanly() {
        let mut area = Vec::new();
        area.extend_from_slice(&[b'P', b'X', 12, 1]);
        area.extend_from_slice(&0o120777u32.to_le_bytes());
        area.extend_from_slice(&0o120777u32.to_be_bytes());
        area.extend_from_slice(&[b'N', b'M', 8, 1, 1, b'a', b'b', b'c']);
        area.extend_from_slice(&[b'N', b'M', 6, 1, 0, b'd']);
        area.extend_from_slice(&[b'N', b'M', 5, 1, 0b010]); // CURRENT: ignored
        area.extend_from_slice(&[b'S', b'T', 4, 1]);
        area.extend_from_slice(&[b'R', b'E', 4, 1]); // after ST: ignored
        let mut info = RrInfo::default();
        assert_eq!(scan(&area, &mut info), None);
        assert_eq!(&info.name[..], b"abcd");
        assert!(info.is_symlink() && !info.is_special() && !info.relocated);

        // Lying lengths stop the scan without reading past the area.
        for bad in [
            vec![b'N', b'M', 0, 1],
            vec![b'N', b'M', 3, 1],
            vec![b'N', b'M', 200, 1, 0],
        ] {
            let mut info = RrInfo::default();
            assert_eq!(scan(&bad, &mut info), None);
            assert!(!info.has_name);
        }

        let mut ce = vec![b'C', b'E', 28, 1];
        for v in [7u32, 100, 50] {
            ce.extend_from_slice(&v.to_le_bytes());
            ce.extend_from_slice(&v.to_be_bytes());
        }
        let mut info = RrInfo::default();
        assert_eq!(
            scan(&ce, &mut info),
            Some(Continuation {
                lba: 7,
                offset: 100,
                len: 50
            })
        );
    }

    #[test]
    fn device_modes_are_special() {
        for (mode, special) in [
            (0o020644, true),
            (0o060644, true),
            (0o010644, true),
            (0o140755, true),
            (0o100644, false),
            (0o040755, false),
            (0, false),
        ] {
            let info = RrInfo {
                mode: Some(mode),
                ..RrInfo::default()
            };
            assert_eq!(info.is_special(), special, "{mode:o}");
        }
    }
}
