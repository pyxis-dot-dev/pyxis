//! Disc sectors read straight from an encrypted vault entry.

use crate::archive::reader::VaultEntryReader;
use pyxis_disc::{SECTOR_SIZE, SectorSource};
use std::io::{self, Read, Seek, SeekFrom};

/// A [`SectorSource`] over a vault entry. Decrypted bytes exist only in the
/// reader's 64 KiB `Zeroizing` window; every refill checks Lock and Cancel.
pub struct VaultSectorSource {
    reader: VaultEntryReader,
}

impl VaultSectorSource {
    pub fn new(reader: VaultEntryReader) -> Self {
        Self { reader }
    }
}

impl SectorSource for VaultSectorSource {
    fn byte_len(&self) -> u64 {
        self.reader.len()
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        let offset = lba
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "sector number overflow"))?;
        self.reader.seek(SeekFrom::Start(offset))?;
        self.reader.read_exact(buf)
    }
}
