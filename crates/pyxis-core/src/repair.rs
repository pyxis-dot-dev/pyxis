//! `vault.pxr`: what is needed to repair a damaged vault (docs/FORMAT.md §10).
//!
//! It has parity pages for the pages of `vault.pxc`, as a RAID has for its
//! disks, and a copy of `vault.pxh`. If a disk loses or changes some pages, they
//! are worked out again. It is made from encrypted pages only, so it needs no
//! key and tells nobody more than `vault.pxc` does.
//!
//! Up to 48 pages and 3 parity pages are a stripe. Pages next to each other are
//! in different stripes, so that 48 of them in a row can be lost. Every page has
//! hashes of its blocks, which say what is damaged. So what comes out of a repair
//! is either exactly what was there before, or nothing.
//!
//! **Whether a page was changed or damaged** can be told without a key: every
//! write of a page starts with new random bytes (`R`, see `container.rs`), and
//! all of it looks random. If a part of it is still the same, or is one byte
//! again and again, or can't be read, it was not Pyxis that changed it.

use crate::cipher::FILE_RANDOM_LEN;
use crate::store::{self, HEADER_FILE, VaultLock};
use crate::vault::{Header, MAX_HEADER_LEN};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const REPAIR_FILE: &str = "vault.pxr";

const MAGIC: &[u8; 4] = b"PXRP";
const VERSION: u8 = 1;
/// The head of the file: a fixed part, then the copy of `vault.pxh`.
const HEAD_LEN: usize = 32 * 1024;
const FIXED_LEN: usize = 64;
const DATA: u32 = 48;
const PARITY: u32 = 3;
/// This many stripes take turns.
const STRIPES: u32 = 16;
const GROUP: u32 = DATA * STRIPES;
const HASH_LEN: usize = 16;
const DIGEST_LEN: usize = 32;
/// The superblocks are the first two pages of `vault.pxc`.
const SLOTS: u32 = 2;

type Hash = [u8; HASH_LEN];
type Random = [u8; FILE_RANDOM_LEN];

/// What an [`update`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Repaired {
    /// Damaged pages that are as they were again.
    pub pages: u64,
    /// Damaged pages that could not be repaired.
    pub lost: u64,
}

/// What [`update`] looks at.
#[derive(Debug, Clone, Copy)]
pub enum Look<'a> {
    /// The pages that were written since the last time, and these, which are
    /// numbered as in `vault.pxc`. Reads only the start of all others.
    Changes(&'a [u32]),
    /// Every byte.
    Everything,
}

pub fn is_protected(dir: &Path) -> bool {
    dir.join(REPAIR_FILE).is_file()
}

/// Deletes the repair file.
pub fn remove(dir: &Path, lock: &VaultLock) -> io::Result<()> {
    check_lock(dir, lock)?;
    match fs::remove_file(dir.join(REPAIR_FILE)) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Brings `vault.pxr` up to date, or makes it, and repairs what is damaged in
/// `vault.pxc`. `goes_on` gets how many pages are done and how many there are,
/// and says whether to go on. If it says no, the error is `Interrupted`, and the
/// next update does the rest. See [`Update`] for the vault and its `header`.
pub fn update(
    dir: &Path,
    lock: &VaultLock,
    header: &Header,
    look: Look<'_>,
    goes_on: &mut dyn FnMut(u64, u64) -> bool,
) -> io::Result<Repaired> {
    let mut update = Update::start(dir, lock, header, look)?;
    while let Some((done, all)) = update.step()? {
        if !goes_on(done, all) {
            return Err(ErrorKind::Interrupted.into());
        }
    }
    update.finish()
}

/// An [`update`] in steps of up to 48 pages. Needs no key. Nothing may write to
/// the vault during a step, and after it was written to, a new update has to be
/// started. It is safe to drop this at any time: the next update does the rest.
pub struct Update {
    dir: PathBuf,
    vault: File,
    file: File,
    head: Head,
    looks_at_all: bool,
    looks_at: Vec<u32>,
    work: Work,
    group: u32,
    /// Of the stripes in this group.
    stripe: usize,
    done: u64,
    result: Repaired,
}

impl Update {
    /// `header` is that of the vault, and has been checked with the key: a damaged
    /// one must not replace the good copy.
    pub fn start(
        dir: &Path,
        lock: &VaultLock,
        header: &Header,
        look: Look<'_>,
    ) -> io::Result<Self> {
        check_lock(dir, lock)?;
        let vault = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join(store::CONTAINER_FILE))?;
        let page_size = header.container().page_size;
        let pages = vault.metadata()?.len() / u64::from(page_size);
        let head = Head {
            vault_id: header.container().vault_id,
            page_size,
            pages: u32::try_from(pages).map_err(|_| invalid())?,
            header: header.to_bytes(),
        };
        let path = dir.join(REPAIR_FILE);
        let mut file = match OpenOptions::new().read(true).write(true).open(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => store::create_new_rw_file(&path)?,
            file => file?,
        };
        // One of another vault, or with another page size, has nothing for this one.
        let old = Head::read(&file).filter(|old| old.is_for(&head.vault_id, page_size));
        if old.as_ref() != Some(&head) {
            head.write(&mut file)?;
        }
        let is_slot_damaged = (0..SLOTS).any(|slot| {
            head.stripe_of(slot).is_some_and(|stripe| {
                let record = Record::read(&file, &head, &stripe);
                let i = stripe.place_of(slot).unwrap_or_default();
                page_state(&vault, &head, &stripe, record.as_ref(), i) == State::Damaged
            })
        });
        // Before the first record is changed.
        let may_repair_slots = is_slot_damaged && is_from_then(&vault, &file, &head);
        Ok(Self {
            dir: dir.to_path_buf(),
            vault,
            file,
            head,
            looks_at_all: matches!(look, Look::Everything),
            looks_at: match look {
                Look::Changes(pages) => pages.to_vec(),
                Look::Everything => Vec::new(),
            },
            work: Work::new(page_size as usize, may_repair_slots),
            group: 0,
            stripe: 0,
            done: 0,
            result: Repaired::default(),
        })
    }

    /// Returns how many pages are done and how many there are, or `None` if there
    /// is nothing left but to [`finish`](Self::finish).
    pub fn step(&mut self) -> io::Result<Option<(u64, u64)>> {
        if self.group >= self.head.pages.div_ceil(GROUP) {
            return Ok(None);
        }
        let Some(stripe) = self.head.stripes_in(self.group).nth(self.stripe) else {
            (self.group, self.stripe) = (self.group + 1, 0);
            return self.step();
        };
        let is_all = self.looks_at_all || self.looks_at.iter().any(|page| stripe.has(*page));
        self.work.update(
            &mut self.vault,
            &mut self.file,
            &self.head,
            &stripe,
            is_all,
            &mut self.result,
        )?;
        self.stripe += 1;
        self.done += u64::from(stripe.data);
        Ok(Some((self.done, u64::from(self.head.pages))))
    }

    /// After the last step.
    pub fn finish(self) -> io::Result<Repaired> {
        self.file.set_len(self.head.file_len())?;
        if self.result.pages > 0 {
            self.vault.sync_all()?;
        }
        self.file.sync_all()?;
        store::sync_dir(&self.dir);
        Ok(self.result)
    }
}

// ---- The copy of vault.pxh ------------------------------------------------------

/// Before `vault.pxh` is replaced: the old one must not stay in the repair file,
/// or the old password would still open the vault.
pub(crate) fn forget_header(dir: &Path) -> io::Result<()> {
    change_header(dir, &[])
}

/// After `vault.pxh` was replaced.
pub(crate) fn keep_header(dir: &Path, header: &Header) -> io::Result<()> {
    change_header(dir, &header.to_bytes())
}

fn change_header(dir: &Path, header: &[u8]) -> io::Result<()> {
    let path = dir.join(REPAIR_FILE);
    let mut file = match OpenOptions::new().read(true).write(true).open(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        file => file?,
    };
    match Head::read(&file) {
        Some(mut head) => {
            head.header = header.to_vec();
            head.write(&mut file)?;
        }
        // Whatever is in there.
        None => write_at(&mut file, 0, &[0; HEAD_LEN])?,
    }
    file.sync_all()
}

/// The copy, for a vault whose `vault.pxh` is gone or can't be read.
pub(crate) fn header_copy(dir: &Path) -> Option<Header> {
    if !dir.join(store::CONTAINER_FILE).is_file() {
        return None;
    }
    let head = Head::read(&File::open(dir.join(REPAIR_FILE)).ok()?)?;
    let header = Header::from_bytes(&head.header).ok()?;
    let container = header.container();
    head.is_for(&container.vault_id, container.page_size)
        .then_some(header)
}

/// Puts the copy in the place of `vault.pxh`. Whether there is one.
pub(crate) fn restore_header(dir: &Path, lock: &VaultLock) -> io::Result<bool> {
    check_lock(dir, lock)?;
    let Some(header) = header_copy(dir) else {
        return Ok(false);
    };
    store::write_file_atomic(dir, HEADER_FILE, &header.to_bytes())?;
    Ok(true)
}

/// Whether this folder, which has no `vault.pxh`, is a vault anyway.
pub fn has_header(dir: &Path) -> bool {
    header_copy(dir).is_some()
}

// ---- Reading a damaged vault ------------------------------------------------------

/// For pages that turn out to be damaged while a vault is open. Changes nothing
/// on the disk. The repair file, if there is one, is opened when it is needed:
/// it can be made, changed or deleted meanwhile.
pub(crate) struct Repair {
    path: PathBuf,
    vault_id: [u8; 16],
    page_size: u32,
    /// The pages that it was good for. [`update`] writes them back later.
    used_for: Mutex<Vec<u32>>,
}

impl Repair {
    pub(crate) fn new(dir: &Path, vault_id: &[u8; 16], page_size: u32) -> Self {
        Self {
            path: dir.join(REPAIR_FILE),
            vault_id: *vault_id,
            page_size,
            used_for: Mutex::default(),
        }
    }

    fn open(&self) -> Option<(File, Head)> {
        let file = File::open(&self.path).ok()?;
        let head = Head::read(&file).filter(|head| head.is_for(&self.vault_id, self.page_size))?;
        Some((file, head))
    }

    /// The page (numbered as in the file `vault`) as it was at the last
    /// [`update`]. That can be long ago: the caller has to authenticate it.
    pub(crate) fn rebuild(&self, vault: &File, page: u32) -> Option<Vec<u8>> {
        let (file, head) = self.open()?;
        let stripe = head.stripe_of(page)?;
        let record = Record::read(&file, &head, &stripe)?;
        rebuild(vault, &file, &head, &stripe, &record, page)
    }

    /// A superblock, or `None` if the vault was written to since: then the old
    /// one would take back what was saved, and nobody would notice.
    pub(crate) fn rebuild_slot(&self, vault: &File, slot: u32) -> Option<Vec<u8>> {
        let (file, head) = self.open()?;
        is_from_then(vault, &file, &head).then(|| self.rebuild(vault, slot))?
    }

    pub(crate) fn was_used_for(&self, page: u32) {
        let mut pages = self.used_for.lock().unwrap_or_else(|p| p.into_inner());
        if !pages.contains(&page) {
            pages.push(page);
        }
    }

    pub(crate) fn used_for(&self) -> Vec<u32> {
        let pages = self.used_for.lock().unwrap_or_else(|p| p.into_inner());
        pages.clone()
    }

    /// These are as they should be again.
    pub(crate) fn were_repaired(&self, repaired: &[u32]) {
        let mut pages = self.used_for.lock().unwrap_or_else(|p| p.into_inner());
        pages.retain(|page| !repaired.contains(page));
    }
}

// ---- What is where ---------------------------------------------------------------

#[derive(PartialEq, Eq)]
struct Head {
    vault_id: [u8; 16],
    page_size: u32,
    /// All of `vault.pxc`, with the superblocks.
    pages: u32,
    /// The copy of `vault.pxh`, or nothing.
    header: Vec<u8>,
}

/// Some pages of `vault.pxc`, and where in `vault.pxr` their record is.
struct Stripe {
    first: u32,
    /// From one of its pages to the next one.
    step: u32,
    data: u32,
    at: u64,
}

impl Head {
    fn is_for(&self, vault_id: &[u8; 16], page_size: u32) -> bool {
        self.vault_id == *vault_id && self.page_size == page_size
    }

    fn read(file: &File) -> Option<Self> {
        let mut bytes = vec![0; HEAD_LEN];
        read_at(file, 0, &mut bytes).ok()?;
        let number = |at: usize| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
        let digest = FIXED_LEN - DIGEST_LEN..FIXED_LEN;
        let is_ok = bytes[..4] == *MAGIC
            && bytes[4] == VERSION
            && bytes[digest.clone()] == head_digest(&bytes)[..];
        if !is_ok {
            return None;
        }
        let (page_size, len) = (number(24)?, u32::from(bytes[6]) << 8 | u32::from(bytes[5]));
        let sizes = crate::container::MIN_PAGE_SIZE..=crate::container::MAX_PAGE_SIZE;
        Some(Self {
            vault_id: bytes[8..24].try_into().ok()?,
            page_size: Some(page_size).filter(|size| sizes.contains(size))?,
            pages: number(28)?,
            header: bytes[FIXED_LEN..].get(..len as usize)?.to_vec(),
        })
    }

    fn write(&self, file: &mut File) -> io::Result<()> {
        if self.header.len() > MAX_HEADER_LEN {
            return Err(invalid());
        }
        let mut bytes = vec![0; HEAD_LEN];
        bytes[..4].copy_from_slice(MAGIC);
        bytes[4] = VERSION;
        bytes[5..7].copy_from_slice(&(self.header.len() as u16).to_le_bytes());
        bytes[8..24].copy_from_slice(&self.vault_id);
        bytes[24..28].copy_from_slice(&self.page_size.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.pages.to_le_bytes());
        bytes[FIXED_LEN..][..self.header.len()].copy_from_slice(&self.header);
        let digest = head_digest(&bytes);
        bytes[FIXED_LEN - DIGEST_LEN..FIXED_LEN].copy_from_slice(&digest);
        write_at(file, 0, &bytes)
    }

    /// Pages are checked in blocks of this size: small, so that many small damages can be repaired.
    fn block_size(&self) -> usize {
        (self.page_size as usize / 64).clamp(1024, 16 * 1024)
    }

    fn blocks(&self) -> usize {
        self.page_size as usize / self.block_size()
    }

    /// Where block `block` of a page is. The last one is longer if the size of a
    /// page is an odd one.
    fn block(&self, block: usize) -> Range<usize> {
        let start = block * self.block_size();
        let is_last = block + 1 == self.blocks();
        start..if is_last {
            self.page_size as usize
        } else {
            start + self.block_size()
        }
    }

    fn hashes<'a>(&'a self, page: &'a [u8]) -> impl Iterator<Item = Hash> + 'a {
        (0..self.blocks()).map(|block| hash(&page[self.block(block)]))
    }

    /// The length of what is stored for a stripe: hashes, and parity pages.
    fn record_len(&self, data: u32) -> u64 {
        record_head_len(self.blocks(), data) as u64 + u64::from(PARITY) * u64::from(self.page_size)
    }

    fn stripes(&self) -> impl Iterator<Item = Stripe> + '_ {
        (0..self.pages.div_ceil(GROUP)).flat_map(|group| self.stripes_in(group))
    }

    /// The last group can be smaller.
    fn stripes_in(&self, group: u32) -> impl Iterator<Item = Stripe> + '_ {
        let start = group * GROUP;
        let pages = (self.pages - start).min(GROUP);
        let step = pages.div_ceil(DATA);
        let full = u64::from(STRIPES) * self.record_len(DATA);
        let mut at = HEAD_LEN as u64 + u64::from(group) * full;
        (0..step).map(move |i| {
            let data = (pages - i).div_ceil(step);
            let stripe = Stripe {
                first: start + i,
                step,
                data,
                at,
            };
            at += self.record_len(stripe.data);
            stripe
        })
    }

    fn stripe_of(&self, page: u32) -> Option<Stripe> {
        let mut stripes = (page < self.pages).then(|| self.stripes_in(page / GROUP))?;
        stripes.find(|stripe| stripe.has(page))
    }

    fn file_len(&self) -> u64 {
        let last = self.pages.div_ceil(GROUP).checked_sub(1);
        let last = last.and_then(|group| self.stripes_in(group).last());
        last.map_or(HEAD_LEN as u64, |stripe| {
            stripe.at + self.record_len(stripe.data)
        })
    }
}

impl Stripe {
    fn page(&self, i: u32) -> u32 {
        self.first + i * self.step
    }

    fn place_of(&self, page: u32) -> Option<u32> {
        let from_first = page.checked_sub(self.first)?;
        let is_in = from_first.is_multiple_of(self.step) && from_first / self.step < self.data;
        is_in.then(|| from_first / self.step)
    }

    fn has(&self, page: u32) -> bool {
        self.place_of(page).is_some()
    }
}

fn record_head_len(blocks: usize, data: u32) -> usize {
    DIGEST_LEN + data as usize * FILE_RANDOM_LEN + (data + PARITY) as usize * blocks * HASH_LEN
}

fn head_digest(bytes: &[u8]) -> [u8; DIGEST_LEN] {
    let mut sha = Sha256::new_with_prefix(b"pyxis/repair/head");
    sha.update(&bytes[..FIXED_LEN - DIGEST_LEN]);
    sha.update(&bytes[FIXED_LEN..]);
    sha.finalize().into()
}

/// What is known about the pages of a stripe.
struct Record {
    /// The `R` of each data page.
    randoms: Vec<Random>,
    /// For each block of each page, first the data and then the parity.
    hashes: Vec<Hash>,
}

impl Record {
    fn read(file: &File, head: &Head, stripe: &Stripe) -> Option<Self> {
        let mut bytes = vec![0; record_head_len(head.blocks(), stripe.data)];
        read_at(file, stripe.at, &mut bytes).ok()?;
        let (digest, rest) = bytes.split_at(DIGEST_LEN);
        if digest != Self::digest(head, stripe, rest) {
            return None;
        }
        let (randoms, hashes) = rest.split_at(stripe.data as usize * FILE_RANDOM_LEN);
        Some(Self {
            randoms: randoms.as_chunks().0.to_vec(),
            hashes: hashes.as_chunks().0.to_vec(),
        })
    }

    fn write(&self, file: &mut File, head: &Head, stripe: &Stripe) -> io::Result<()> {
        let rest = [self.randoms.concat(), self.hashes.concat()].concat();
        let digest = Self::digest(head, stripe, &rest);
        write_at(file, stripe.at, &[&digest[..], &rest].concat())
    }

    /// Names the stripe too: when the vault grows, another one can have this place.
    fn digest(head: &Head, stripe: &Stripe, rest: &[u8]) -> [u8; DIGEST_LEN] {
        let mut sha = Sha256::new_with_prefix(b"pyxis/repair/stripe");
        sha.update(head.vault_id);
        for number in [stripe.first, stripe.step, stripe.data] {
            sha.update(number.to_le_bytes());
        }
        sha.update(rest);
        sha.finalize().into()
    }

    /// `i` counts the data pages of the stripe and then its parity pages.
    fn hash(&self, head: &Head, i: u32, block: usize) -> Hash {
        self.hashes[i as usize * head.blocks() + block]
    }

    fn page(&self, head: &Head, i: u32) -> (&Random, &[Hash]) {
        let blocks = head.blocks();
        (
            &self.randoms[i as usize],
            &self.hashes[i as usize * blocks..][..blocks],
        )
    }

    /// Nothing has these hashes, so this page counts as missing from now on.
    fn forget(&mut self, head: &Head, stripe: &Stripe, page: u32) {
        if let Some(i) = stripe.place_of(page) {
            let blocks = head.blocks();
            self.hashes[i as usize * blocks..][..blocks].fill(Hash::default());
        }
    }
}

// ---- Updating a stripe -------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Same,
    /// Written by Pyxis since.
    New,
    Damaged,
}

/// Is `page` still as `hashes` say?
fn compare(head: &Head, page: &[u8], old: Option<(&Random, &[Hash])>, new: &[Hash]) -> State {
    // Encrypted data is never this regular.
    let is_blank = (0..head.blocks())
        .map(|block| &page[head.block(block)])
        .any(|block| block.iter().all(|b| *b == block[0]));
    let Some((random, old)) = old else {
        return if is_blank { State::Damaged } else { State::New };
    };
    match old.iter().zip(new).filter(|(a, b)| a == b).count() {
        n if n == old.len() => State::Same,
        0 if !is_blank && page[..FILE_RANDOM_LEN] != *random => State::New,
        _ => State::Damaged,
    }
}

/// Whether Pyxis has written no page since the last update that was finished.
fn is_from_then(vault: &File, file: &File, head: &Head) -> bool {
    head.stripes().all(|stripe| {
        Record::read(file, head, &stripe).is_some_and(|record| {
            is_unchanged(vault, head, &stripe, &record)
                || (0..stripe.data)
                    .all(|i| page_state(vault, head, &stripe, Some(&record), i) != State::New)
        })
    })
}

fn page_state(
    vault: &File,
    head: &Head,
    stripe: &Stripe,
    record: Option<&Record>,
    i: u32,
) -> State {
    let mut page = vec![0; head.page_size as usize];
    let offset = u64::from(stripe.page(i)) * u64::from(head.page_size);
    if read_at(vault, offset, &mut page).is_err() {
        return State::Damaged;
    }
    let old = record.map(|record| record.page(head, i));
    compare(head, &page, old, &head.hashes(&page).collect::<Vec<_>>())
}

struct Work {
    may_repair_slots: bool,
    // Buffers of one page each.
    page: Vec<u8>,
    parity: [Vec<u8>; PARITY as usize],
}

impl Work {
    fn new(page_size: usize, may_repair_slots: bool) -> Self {
        let page = vec![0; page_size];
        Self {
            may_repair_slots,
            parity: std::array::from_fn(|_| page.clone()),
            page,
        }
    }

    fn update(
        &mut self,
        vault: &mut File,
        file: &mut File,
        head: &Head,
        stripe: &Stripe,
        is_all: bool,
        result: &mut Repaired,
    ) -> io::Result<()> {
        let old = Record::read(file, head, stripe);
        if !is_all
            && let Some(old) = &old
            && is_unchanged(vault, head, stripe, old)
        {
            return Ok(());
        }
        let (mut new, mut damaged, has_new) = self.encode(vault, head, stripe, old.as_ref());
        if !damaged.is_empty() {
            let mut lost = Vec::new();
            for page in &damaged {
                // See `Repair::rebuild_slot`.
                let may = *page >= SLOTS || self.may_repair_slots;
                let good = old.as_ref().filter(|_| may);
                let good = good.and_then(|old| rebuild(vault, file, head, stripe, old, *page));
                match good {
                    Some(good) => {
                        let offset = u64::from(*page) * u64::from(head.page_size);
                        write_at(vault, offset, &good)?;
                        result.pages += 1;
                    }
                    None => lost.push(*page),
                }
            }
            result.lost += lost.len() as u64;
            if !lost.is_empty() && !has_new && old.is_some() {
                // What is stored may still help later, for example when a disk
                // can be read again.
                return Ok(());
            }
            (new, damaged, _) = self.encode(vault, head, stripe, old.as_ref());
            for page in damaged {
                if !lost.contains(&page) {
                    return Err(io::Error::other(
                        "the disk does not keep what is written to it",
                    ));
                }
                new.forget(head, stripe, page);
            }
        }
        let is_same = old.is_some_and(|old| {
            old.hashes == new.hashes
                && (0..PARITY).all(|i| {
                    let offset = parity_offset(head, stripe, i);
                    let is_read = read_at(file, offset, &mut self.page).is_ok();
                    is_read && self.page == self.parity[i as usize]
                })
        });
        if !is_same {
            // Until the record is there, the hashes of the old one say that these
            // are not its parity pages.
            for (i, parity) in (0..PARITY).zip(&self.parity) {
                write_at(file, parity_offset(head, stripe, i), parity)?;
            }
            new.write(file, head, stripe)?;
        }
        Ok(())
    }

    /// The parity of the pages as they are now, which are damaged, and whether
    /// any is new.
    fn encode(
        &mut self,
        vault: &File,
        head: &Head,
        stripe: &Stripe,
        old: Option<&Record>,
    ) -> (Record, Vec<u32>, bool) {
        let mut damaged = Vec::new();
        let mut has_new = false;
        let mut randoms = Vec::new();
        let mut hashes = Vec::new();
        for parity in &mut self.parity {
            parity.fill(0);
        }
        // From the last to the first: see `add_to_parity`.
        for i in (0..stripe.data).rev() {
            let offset = u64::from(stripe.page(i)) * u64::from(head.page_size);
            let is_read = read_at(vault, offset, &mut self.page).is_ok();
            if !is_read {
                self.page.fill(0);
            }
            let old = old.map(|old| old.page(head, i));
            let new: Vec<_> = head.hashes(&self.page).collect();
            let state = compare(head, &self.page, old, &new);
            if !is_read || state == State::Damaged {
                damaged.push(stripe.page(i));
            }
            has_new |= is_read && state == State::New;
            hashes.push(new);
            let mut random = Random::default();
            random.copy_from_slice(&self.page[..FILE_RANDOM_LEN]);
            randoms.push(random);
            add_to_parity(&mut self.parity, &self.page);
        }
        hashes.reverse();
        randoms.reverse();
        let mut hashes = hashes.concat();
        for parity in &self.parity {
            hashes.extend(head.hashes(parity));
        }
        (Record { randoms, hashes }, damaged, has_new)
    }
}

/// Whether every page starts as it did.
fn is_unchanged(vault: &File, head: &Head, stripe: &Stripe, old: &Record) -> bool {
    old.randoms.iter().zip(0..).all(|(old, i)| {
        let mut now = Random::default();
        let offset = u64::from(stripe.page(i)) * u64::from(head.page_size);
        read_at(vault, offset, &mut now).is_ok() && now == *old
    })
}

fn parity_offset(head: &Head, stripe: &Stripe, i: u32) -> u64 {
    let head_len = record_head_len(head.blocks(), stripe.data);
    stripe.at + head_len as u64 + u64::from(i) * u64::from(head.page_size)
}

/// `page` as `record` knows it, whatever is in its place now.
fn rebuild(
    vault: &File,
    file: &File,
    head: &Head,
    stripe: &Stripe,
    record: &Record,
    page: u32,
) -> Option<Vec<u8>> {
    let wanted = stripe.place_of(page)?;
    let mut out = Vec::with_capacity(head.page_size as usize);
    for block in 0..head.blocks() {
        let Range { start, end } = head.block(block);
        let len = end - start;
        // Block `block` of page `i`, if it is what it should be.
        let read = |i: u32| {
            let (from, offset) = match i.checked_sub(stripe.data) {
                Some(parity) => (file, parity_offset(head, stripe, parity)),
                None => (vault, u64::from(stripe.page(i)) * u64::from(head.page_size)),
            };
            let mut bytes = vec![0; len];
            read_at(from, offset + start as u64, &mut bytes).ok()?;
            (hash(&bytes) == record.hash(head, i, block)).then_some(bytes)
        };
        let good = match read(wanted) {
            Some(good) => good,
            None => {
                let data: Vec<_> = (0..stripe.data).map(read).collect();
                let parity: Vec<_> = (stripe.data..stripe.data + PARITY).map(read).collect();
                solve(&data, &parity, wanted as usize, len)?
            }
        };
        if hash(&good) != record.hash(head, wanted, block) {
            return None;
        }
        out.extend(good);
    }
    Some(out)
}

// ---- The mathematics ---------------------------------------------------------------
//
// Bytes are the elements of the field with 256 elements, as in AES but with the
// polynomial 0x11D, as in RAID 6. Adding is XOR. With `d_i` for byte `i` of the
// data (0 to 47), the parity bytes are
//
//     p_0 = sum of d_i,  p_1 = sum of 2^i * d_i,  p_2 = sum of 4^i * d_i
//
// This is what RAID-Z3 of ZFS does. Any three lost bytes can be worked out: with
// x_i = 2^i, which are all different, the equations for up to three of them have
// one solution, whichever of the parity bytes are left.

/// Doubles every byte.
fn double(byte: u8) -> u8 {
    (byte << 1) ^ ((byte >> 7) * 0x1D)
}

/// Adds the page before the ones that were added.
fn add_to_parity(parity: &mut [Vec<u8>; PARITY as usize], page: &[u8]) {
    let [p, q, r] = parity;
    // In a form that the compiler turns into vector instructions.
    for (((p, q), r), d) in p.iter_mut().zip(q).zip(r).zip(page) {
        *p ^= d;
        *q = double(*q) ^ d;
        *r = double(double(*r)) ^ d;
    }
}

fn multiply(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b > 0 {
        product ^= a * (b & 1);
        a = double(a);
        b >>= 1;
    }
    product
}

fn power(base: u8, exponent: usize) -> u8 {
    (0..exponent).fold(1, |product, _| multiply(product, base))
}

fn invert(a: u8) -> u8 {
    // a^255 is 1.
    power(a, 254)
}

/// Adds `factor` times `from` to `to`.
fn add_times(to: &mut [u8], factor: u8, from: &[u8]) {
    let table: [u8; 256] = std::array::from_fn(|byte| multiply(byte as u8, factor));
    for (to, from) in to.iter_mut().zip(from) {
        *to ^= table[usize::from(*from)];
    }
}

/// Block `wanted` of `data`, in which it and maybe others are missing.
fn solve(
    data: &[Option<Vec<u8>>],
    parity: &[Option<Vec<u8>>],
    wanted: usize,
    len: usize,
) -> Option<Vec<u8>> {
    let missing: Vec<usize> = (0..data.len()).filter(|i| data[*i].is_none()).collect();
    // How often `data[i]` is in parity `row`.
    let factor = |row: usize, i: usize| power(power(2, i), row);
    // One equation for each missing block: its factors, and what they add up to.
    let mut equations: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for (row, sum) in parity.iter().enumerate() {
        let Some(sum) = sum else { continue };
        if equations.len() == missing.len() {
            break;
        }
        let mut sum = sum.clone();
        for (i, block) in data.iter().enumerate() {
            if let Some(block) = block {
                add_times(&mut sum, factor(row, i), block);
            }
        }
        let factors = missing.iter().map(|i| factor(row, *i)).collect();
        equations.push((factors, sum));
    }
    if equations.len() < missing.len() {
        return None;
    }
    for column in 0..missing.len() {
        let usable = (column..equations.len()).find(|row| equations[*row].0[column] != 0)?;
        equations.swap(column, usable);
        let (factors, sum) = equations[column].clone();
        let one = invert(factors[column]);
        let mut scaled = (vec![0; factors.len()], vec![0; len]);
        add_times(&mut scaled.0, one, &factors);
        add_times(&mut scaled.1, one, &sum);
        for (row, (factors, sum)) in equations.iter_mut().enumerate() {
            let times = factors[column];
            if row != column && times != 0 {
                add_times(factors, times, &scaled.0);
                add_times(sum, times, &scaled.1);
            }
        }
        equations[column] = scaled;
    }
    let place = missing.iter().position(|i| *i == wanted)?;
    Some(equations.swap_remove(place).1)
}

// ---- Small things ---------------------------------------------------------------------

fn hash(block: &[u8]) -> Hash {
    let mut out = Hash::default();
    out.copy_from_slice(&Sha256::digest(block)[..HASH_LEN]);
    out
}

fn check_lock(dir: &Path, lock: &VaultLock) -> io::Result<()> {
    match lock.dir() == dir {
        true => Ok(()),
        false => Err(invalid()),
    }
}

fn invalid() -> io::Error {
    ErrorKind::InvalidInput.into()
}

fn write_at(file: &mut File, offset: u64, bytes: &[u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(bytes)
}

fn read_at(file: &File, offset: u64, into: &mut [u8]) -> io::Result<()> {
    let len = u32::try_from(into.len()).map_err(|_| invalid())?;
    into.copy_from_slice(&crate::container::read_at(file, offset, len)?);
    Ok(())
}

#[cfg(test)]
mod tests;
