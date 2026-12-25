//! El Torito boot catalog, read for information only (Pyxis never boots or
//! runs anything from an image).

use crate::text::{byte, le16, le32};

/// "EL TORITO SPECIFICATION" in a boot record's boot system identifier.
pub(crate) const EL_TORITO_ID: &[u8] = b"EL TORITO SPECIFICATION";

/// Most boot entries kept (one catalog sector holds 64 slots).
const MAX_BOOT_ENTRIES: usize = 64;

/// The boot catalog of a bootable image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ElTorito {
    pub catalog_lba: u32,
    /// The catalog's validation entry checked out.
    pub catalog_valid: bool,
    pub entries: Vec<BootEntry>,
}

/// One boot image the catalog lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootEntry {
    /// 0 = x86 BIOS, 1 = PowerPC, 2 = Mac, 0xEF = UEFI.
    pub platform: u8,
    pub bootable: bool,
    /// 0 = no emulation, 1–3 = floppy, 4 = hard disk.
    pub emulation: u8,
    pub load_rba: u32,
    /// Virtual 512-byte sectors loaded at boot.
    pub sector_count: u16,
}

impl BootEntry {
    pub fn platform_name(&self) -> &'static str {
        match self.platform {
            0 => "x86 BIOS",
            1 => "PowerPC",
            2 => "Mac",
            0xEF => "UEFI",
            _ => "other",
        }
    }
}

fn entry(slot: &[u8], platform: u8) -> BootEntry {
    BootEntry {
        platform,
        bootable: byte(slot, 0) == 0x88,
        emulation: byte(slot, 1) & 0x0F,
        load_rba: le32(slot, 8),
        sector_count: le16(slot, 6),
    }
}

/// Parses one catalog sector. Never panics; a bad validation entry gives
/// `catalog_valid: false` and no entries.
pub(crate) fn parse_catalog(catalog_lba: u32, sector: &[u8]) -> ElTorito {
    let mut out = ElTorito {
        catalog_lba,
        ..ElTorito::default()
    };
    let slots: Vec<&[u8]> = sector.as_chunks::<32>().0.iter().map(|s| &s[..]).collect();
    let Some(validation) = slots.first() else {
        return out;
    };
    let sum = validation
        .as_chunks::<2>()
        .0
        .iter()
        .fold(0u16, |acc, w| acc.wrapping_add(u16::from_le_bytes(*w)));
    if validation[0] != 1 || validation[30] != 0x55 || validation[31] != 0xAA || sum != 0 {
        return out;
    }
    out.catalog_valid = true;
    let mut platform = validation[1];
    if let Some(default) = slots.get(1) {
        out.entries.push(entry(default, platform));
    }

    // Section headers (0x90 more follow, 0x91 final), each followed by its
    // entries and their 0x44 extensions.
    let mut i = 2;
    while i < slots.len() && out.entries.len() < MAX_BOOT_ENTRIES {
        let header = slots[i];
        if !matches!(header[0], 0x90 | 0x91) {
            break;
        }
        platform = header[1];
        let count = usize::from(le16(header, 2));
        i += 1;
        let mut taken = 0;
        while taken < count && i < slots.len() && out.entries.len() < MAX_BOOT_ENTRIES {
            if slots[i][0] != 0x44 {
                out.entries.push(entry(slots[i], platform));
                taken += 1;
            }
            i += 1;
        }
        if header[0] == 0x91 {
            break;
        }
    }
    out
}
