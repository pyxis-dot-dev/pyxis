//! When a file was last changed and a photo was taken, and what a newer
//! Pyxis has noted about a file: the optional fields of an index entry
//! (docs/FORMAT.md §4.3).
//!
//! They are for sorting and for people to read. Nothing depends on them: a
//! file whose dates do not fit in the index is saved without.

use super::{Container, ContainerError, IndexSize, TLV_HEADER_LEN, check_lock, encode_tlv};
use crate::store::VaultLock;
use crate::vault::{ContainerParams, EntryId};
use std::fs::File;
use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// When the file was last changed, before it came into the vault or in it:
/// seconds since 1970 (i64).
const ENTRY_FIELD_MODIFIED: u16 = 1;
/// When the picture was taken: [`Taken`].
const ENTRY_FIELD_TAKEN: u16 = 2;
const MODIFIED_LEN: usize = 8;
const TAKEN_LEN: usize = 8 + 2;
/// In the place of the minutes: the camera did not say.
const NO_OFFSET: i16 = i16::MIN;
/// The most that the dates of one file add to the index.
const MAX_DATES_LEN: usize = 2 * TLV_HEADER_LEN + MODIFIED_LEN + TAKEN_LEN;

/// The years 1 to 9999. Others are a mistake, and many calendars cannot show
/// them.
const SECONDS: std::ops::RangeInclusive<i64> = -62_135_596_800..=253_402_300_799;
/// No place on earth is further from UTC.
const MAX_OFFSET: u16 = 18 * 60;

/// When a photo or a video was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Taken {
    /// What the clock of the camera showed, in seconds since 1970-01-01 00:00
    /// on that clock.
    pub local: i64,
    /// By how many minutes that clock was ahead of UTC. Many cameras do not
    /// say, and then nobody knows the exact time.
    pub offset_minutes: Option<i16>,
}

/// What is known about the age of a file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EntryDates {
    /// When the content was last changed, in seconds since 1970 UTC.
    pub modified: Option<i64>,
    pub taken: Option<Taken>,
}

impl EntryDates {
    /// For a file of which only this time is known.
    pub fn changed_at(time: SystemTime) -> EntryDates {
        let secs = match time.duration_since(UNIX_EPOCH) {
            Ok(after) => i64::try_from(after.as_secs()).ok(),
            Err(before) => i64::try_from(before.duration().as_secs()).ok().map(|s| -s),
        };
        EntryDates {
            modified: secs,
            taken: None,
        }
    }

    /// Gives an exported file its time of change, if that is known.
    pub fn set_on(&self, file: &File) -> io::Result<()> {
        let Some(secs) = self.modified else {
            return Ok(());
        };
        let since = Duration::from_secs(secs.unsigned_abs());
        let time = if secs < 0 {
            UNIX_EPOCH.checked_sub(since)
        } else {
            UNIX_EPOCH.checked_add(since)
        };
        time.map_or(Ok(()), |time| file.set_modified(time))
    }

    /// The dates that a calendar can show. The others count as unknown.
    fn sane(self) -> EntryDates {
        let has_offset = |t: &Taken| {
            t.offset_minutes
                .is_none_or(|minutes| minutes.unsigned_abs() <= MAX_OFFSET)
        };
        EntryDates {
            modified: self.modified.filter(|secs| SECONDS.contains(secs)),
            taken: self
                .taken
                .filter(|t| SECONDS.contains(&t.local) && has_offset(t)),
        }
    }
}

/// The optional fields of one entry.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct About {
    dates: EntryDates,
    /// Fields that a newer Pyxis wrote, as they are in the index. They are
    /// true for as long as the content stays the same, so they are kept until
    /// then.
    unknown: Vec<u8>,
}

impl From<EntryDates> for About {
    fn from(dates: EntryDates) -> About {
        About {
            dates: dates.sane(),
            unknown: Vec::new(),
        }
    }
}

impl About {
    pub(crate) fn dates(&self) -> EntryDates {
        self.dates
    }

    /// For the same file with another content, saved at `now` (0: unknown).
    pub(super) fn with_new_content(&self, now: i64) -> About {
        About::from(EntryDates {
            modified: Some(now).filter(|&secs| secs != 0),
            taken: self.dates.taken,
        })
    }

    /// For a copy of which the end is missing.
    pub(super) fn of_a_part(&self) -> About {
        About::from(self.dates)
    }

    /// What two devices know about the same content. It does not matter which
    /// of them asks, or in which order.
    pub(crate) fn join(&self, other: &About) -> About {
        /// The smaller one, if there are two.
        fn first<T: Copy, K: Ord>(a: Option<T>, b: Option<T>, key: impl Fn(T) -> K) -> Option<T> {
            match (a, b) {
                (Some(a), Some(b)) if key(b) < key(a) => Some(b),
                (a, b) => a.or(b),
            }
        }
        let (a, b) = (&self.dates, &other.dates);
        let by_size = |about: &About| (about.unknown.len(), about.unknown.clone());
        About {
            dates: EntryDates {
                // Copying a file can make its date later, never earlier.
                modified: first(a.modified, b.modified, |secs| secs),
                taken: first(a.taken, b.taken, |t| {
                    (t.offset_minutes.is_none(), t.local, t.offset_minutes)
                }),
            },
            unknown: if by_size(self) >= by_size(other) {
                self.unknown.clone()
            } else {
                other.unknown.clone()
            },
        }
    }

    /// How many bytes [`encode`](Self::encode) writes.
    pub(super) fn len(&self) -> usize {
        let modified = self.dates.modified.map_or(0, |_| MODIFIED_LEN);
        let taken = self.dates.taken.map_or(0, |_| TAKEN_LEN);
        let headers = [modified, taken].iter().filter(|len| **len > 0).count();
        modified + taken + headers * TLV_HEADER_LEN + self.unknown.len()
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        if let Some(secs) = self.dates.modified {
            encode_tlv(ENTRY_FIELD_MODIFIED, &secs.to_le_bytes(), out);
        }
        if let Some(taken) = self.dates.taken {
            let mut value = [0; TAKEN_LEN];
            value[..8].copy_from_slice(&taken.local.to_le_bytes());
            let offset = taken.offset_minutes.unwrap_or(NO_OFFSET);
            value[8..].copy_from_slice(&offset.to_le_bytes());
            encode_tlv(ENTRY_FIELD_TAKEN, &value, out);
        }
        out.extend_from_slice(&self.unknown);
    }

    /// Takes in a field that is not critical. A date that makes no sense is
    /// left out: no file should be out of reach because of it.
    pub(super) fn read_field(&mut self, kind: u16, value: &[u8]) {
        let mut dates = self.dates;
        match kind {
            ENTRY_FIELD_MODIFIED => {
                dates.modified = value.try_into().ok().map(i64::from_le_bytes);
            }
            ENTRY_FIELD_TAKEN => {
                dates.taken = value.split_first_chunk().and_then(|(local, offset)| {
                    let offset = i16::from_le_bytes(offset.try_into().ok()?);
                    Some(Taken {
                        local: i64::from_le_bytes(*local),
                        offset_minutes: Some(offset).filter(|&minutes| minutes != NO_OFFSET),
                    })
                });
            }
            _ => return encode_tlv(kind, value, &mut self.unknown),
        }
        self.dates = dates.sane();
    }
}

impl Container {
    /// Adds dates to files that have none yet, and returns to how many. They
    /// are found in the content, so this is no change that a merge has to
    /// know of: another device finds the same.
    pub fn fill_in_dates(
        &mut self,
        lock: &VaultLock,
        found: &[(EntryId, EntryDates)],
    ) -> Result<usize, ContainerError> {
        check_lock(lock, &self.dir)?;
        self.ensure_can_commit()?;
        let mut entries = self.index.entries.clone();
        let mut filled = 0;
        for (id, found) in found {
            let Some(entry) = self.index.by_id.get(id).map(|&at| &mut entries[at]) else {
                continue;
            };
            let (dates, found) = (&mut entry.about.dates, found.sane());
            let before = *dates;
            dates.modified = dates.modified.or(found.modified);
            dates.taken = dates.taken.or(found.taken);
            filled += usize::from(*dates != before);
        }
        if filled == 0 {
            return Ok(0);
        }
        let mut next = self.next_index(entries, self.index.tags.clone())?;
        let has_stamps = next.stamps_section.is_some();
        let n_index = self.reserve(lock, &mut next, 0)?;
        if has_stamps && next.stamps_section.is_none() {
            return Err(ContainerError::Full);
        }
        self.commit_index(lock, next, self.free.clone(), n_index, Vec::new(), None)?;
        Ok(filled)
    }
}

impl IndexSize {
    /// `about` for a new file in an index of this size, or nothing if there is
    /// only room for the file without. The change stamps matter more: a merge
    /// needs them.
    pub(super) fn that_fits(
        self,
        about: About,
        name_len: usize,
        pages: u32,
        params: &ContainerParams,
    ) -> About {
        if about.len() == 0 {
            return about;
        }
        let with = self.plus_new_file(name_len, pages, about.len());
        let without = self.plus_new_file(name_len, pages, 0);
        let fits = with.pages(params).is_ok()
            && (with.keeps_stamps(params) || !without.keeps_stamps(params));
        if fits { about } else { About::default() }
    }

    /// Index pages if up to `files` of the files in it have dates too: never
    /// fewer than it takes in the end.
    pub(super) fn pages_with_dates(
        self,
        files: usize,
        params: &ContainerParams,
    ) -> Result<u32, ContainerError> {
        let dates = files.saturating_mul(MAX_DATES_LEN);
        let with = self.plus_bytes(dates).pages(params);
        Ok(self.pages(params)?.max(with.unwrap_or(0)))
    }
}

#[cfg(test)]
#[path = "dates_tests.rs"]
mod tests;
