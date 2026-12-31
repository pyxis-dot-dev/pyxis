use super::*;
use crate::container::{Container, check};
use crate::store::{CONTAINER_FILE, open_exclusive};
use crate::vault::{Algorithm, VaultError, unlock};
use proptest::prelude::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const PW: &[u8] = b"testpass";
const NEW_PW: &[u8] = b"new-testpass";
/// With four blocks.
const PAGE: u32 = 4096;

/// A vault with a file in it.
struct Vault {
    root: PathBuf,
    dir: PathBuf,
    content: Vec<u8>,
}

impl Vault {
    fn new(pages: u32, size: usize) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("pyxis-repair-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let dir = root.join("vault");
        let content: Vec<u8> = (0..size).map(|i| (i * 7 + i / 256) as u8).collect();
        let (_, _, lock, mut container) =
            Container::create_for_tests(&dir, PW, Algorithm::DEFAULT, PAGE, pages).unwrap();
        container.add(&lock, "a.bin", &content).unwrap();
        Self { root, dir, content }
    }

    fn protected(pages: u32, size: usize) -> Self {
        let vault = Self::new(pages, size);
        assert_eq!(vault.update(Look::Everything), Repaired::default());
        vault
    }

    fn update(&self, look: Look<'_>) -> Repaired {
        let (lock, header) = open_exclusive(&self.dir).unwrap();
        update(&self.dir, &lock, &header, look, &mut |_, _| true).unwrap()
    }

    fn open(&self) -> (VaultLock, Container) {
        let (lock, header) = open_exclusive(&self.dir).unwrap();
        let key = unlock(&header, PW).unwrap();
        let container = Container::open(&self.dir, key, &lock).unwrap();
        (lock, container)
    }

    /// Opens the vault, reads the file, and says how many pages were repaired.
    fn read(&self) -> usize {
        let (_lock, container) = self.open();
        let id = container.list()[0].id;
        assert!(*container.read(&id).unwrap() == self.content);
        container.repaired_pages().len()
    }

    fn bytes(&self) -> Vec<u8> {
        fs::read(self.dir.join(CONTAINER_FILE)).unwrap()
    }

    fn change(&self, file: &str, change: impl FnOnce(&mut Vec<u8>)) {
        let path = self.dir.join(file);
        let mut bytes = fs::read(&path).unwrap();
        change(&mut bytes);
        fs::write(path, bytes).unwrap();
    }

    fn damage(&self, pages: impl IntoIterator<Item = u32>, how: Damage) {
        self.change(CONTAINER_FILE, |bytes| {
            for page in pages {
                let page = &mut bytes[page as usize * PAGE as usize..][..PAGE as usize];
                match how {
                    Damage::Bit => page[2000] ^= 1,
                    Damage::Random => page[..16].fill(9),
                    Damage::Zeros => page.fill(0),
                    Damage::Half => page[2048..].fill(0xFF),
                }
            }
        });
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[derive(Clone, Copy)]
enum Damage {
    Bit,
    Random,
    Zeros,
    Half,
}
const DAMAGES: [Damage; 4] = [Damage::Bit, Damage::Random, Damage::Zeros, Damage::Half];

proptest! {
    /// Any three missing blocks, data or parity, can be worked out.
    #[test]
    fn three_missing_blocks_come_back(
        data in prop::collection::vec(prop::collection::vec(any::<u8>(), 32), 1..=48),
        missing in prop::collection::btree_set(0usize..51, 1..=3),
    ) {
        let mut parity: [Vec<u8>; 3] = std::array::from_fn(|_| vec![0; 32]);
        for block in data.iter().rev() {
            add_to_parity(&mut parity, block);
        }
        let known = |i: usize, block: &Vec<u8>| (!missing.contains(&i)).then(|| block.clone());
        let some_data: Vec<_> = data.iter().enumerate().map(|(i, b)| known(i, b)).collect();
        let some_parity: Vec<_> =
            parity.iter().enumerate().map(|(i, b)| known(48 + i, b)).collect();
        for i in missing.iter().copied().filter(|i| *i < data.len()) {
            let solved = solve(&some_data, &some_parity, i, 32);
            prop_assert_eq!(solved.as_ref(), Some(&data[i]));
        }
    }

    /// Every page is in one stripe, and no two records share a place.
    #[test]
    fn every_page_has_its_place(pages in 1u32..5000) {
        let head = Head { vault_id: [1; 16], page_size: PAGE, pages, header: Vec::new() };
        let mut seen = vec![false; pages as usize];
        let mut end = HEAD_LEN as u64;
        for stripe in head.stripes() {
            prop_assert_eq!(stripe.at, end);
            end += head.record_len(stripe.data);
            prop_assert!((1..=DATA).contains(&stripe.data));
            for i in 0..stripe.data {
                let page = stripe.page(i);
                prop_assert!(!std::mem::replace(&mut seen[page as usize], true));
                prop_assert_eq!(head.stripe_of(page).map(|s| s.at), Some(stripe.at));
            }
        }
        prop_assert!(seen.iter().all(|seen| *seen));
        prop_assert_eq!(head.file_len(), end);
    }

    /// Whatever is in the file, nothing comes out that was not in the vault.
    #[test]
    fn a_broken_file_does_no_harm(
        changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..40),
        len in prop::option::of(any::<prop::sample::Index>()),
    ) {
        let vault = Vault::protected(60, 20_000);
        vault.change(REPAIR_FILE, |bytes| {
            for (at, byte) in &changes {
                let at = at.index(bytes.len());
                bytes[at] = *byte;
            }
            if let Some(len) = &len {
                bytes.truncate(len.index(bytes.len()));
            }
        });
        let before = vault.bytes();
        prop_assert_eq!(vault.read(), 0);
        prop_assert_eq!(vault.update(Look::Everything), Repaired::default());
        prop_assert!(before == vault.bytes());
        // And it is good again.
        vault.damage([10], Damage::Zeros);
        prop_assert_eq!(vault.update(Look::Everything), Repaired { pages: 1, lost: 0 });
        prop_assert!(before == vault.bytes());
    }
}

#[test]
fn an_update_repairs_every_kind_of_damage() {
    for damage in DAMAGES {
        let vault = Vault::protected(100, 200_000);
        let good = vault.bytes();
        // 102 pages in 3 stripes, with 3 parity pages each.
        vault.damage(40..49, damage);
        assert_eq!(
            vault.update(Look::Everything),
            Repaired { pages: 9, lost: 0 }
        );
        assert!(good == vault.bytes());
        assert_eq!(
            vault.read(),
            0,
            "nothing is left to repair when it is opened"
        );
    }
}

#[test]
fn a_burst_of_48_pages_is_repaired() {
    let vault = Vault::protected(800, 2_900_000);
    let good = vault.bytes();
    vault.damage(300..348, Damage::Zeros);
    assert_eq!(vault.read(), 48);
    assert_eq!(vault.update(Look::Everything).pages, 48);
    assert!(good == vault.bytes());
}

#[test]
fn too_much_damage_is_reported_and_changes_nothing() {
    let vault = Vault::protected(100, 200_000);
    vault.damage(40..52, Damage::Half);
    let (damaged, record) = (
        vault.bytes(),
        fs::read(vault.dir.join(REPAIR_FILE)).unwrap(),
    );
    assert_eq!(
        vault.update(Look::Everything),
        Repaired { pages: 0, lost: 12 }
    );
    assert!(damaged == vault.bytes());
    // Some of them may be read again later.
    assert!(record == fs::read(vault.dir.join(REPAIR_FILE)).unwrap());
}

#[test]
fn small_damages_in_many_pages_are_repaired() {
    let vault = Vault::protected(46, 100_000);
    let good = vault.bytes();
    // All in the same stripe, but each block of it has at most three.
    vault.change(CONTAINER_FILE, |bytes| {
        for page in 5..17 {
            bytes[page * PAGE as usize + (page % 4) * 1024 + 500] ^= 4;
        }
    });
    assert_eq!(
        vault.update(Look::Everything),
        Repaired { pages: 12, lost: 0 }
    );
    assert!(good == vault.bytes());
}

#[test]
fn reading_repairs_and_the_next_update_writes_it_back() {
    let vault = Vault::protected(100, 200_000);
    let good = vault.bytes();
    let used: Vec<u32> = {
        let (_lock, container) = vault.open();
        container.pages_of(&container.list()[0].id)
    };
    vault.damage([used[3], used[20]], Damage::Bit);
    let damaged = vault.bytes();
    let (lock, container) = vault.open();
    let id = container.list()[0].id;
    assert!(*container.read(&id).unwrap() == vault.content);
    let mut found = container.repaired_pages();
    found.sort_unstable();
    let mut wanted = vec![used[3], used[20]];
    wanted.sort_unstable();
    assert_eq!(found, wanted);
    assert!(
        damaged == vault.bytes(),
        "an open vault is only read for this"
    );
    drop((lock, container));

    assert_eq!(
        vault.update(Look::Changes(&found)),
        Repaired { pages: 2, lost: 0 }
    );
    assert!(good == vault.bytes());
}

#[test]
fn a_check_finds_no_damage_that_can_be_repaired_but_counts_it() {
    let vault = Vault::protected(100, 200_000);
    let (lock, header) = open_exclusive(&vault.dir).unwrap();
    let run = || {
        let key = unlock(&header, PW).unwrap();
        check(&vault.dir, key, &lock, &mut |_, _| {}, &|| false).unwrap()
    };
    assert!(run().is_fully_ok());
    vault.damage(0..9, Damage::Half);
    let report = run();
    assert!(report.damaged.is_empty() && report.partial.is_empty() && report.index_ok);
    assert!(report.repaired_pages >= 2);
    assert!(!report.is_fully_ok());
}

#[test]
fn damaged_superblocks_are_repaired() {
    for slots in [vec![0], vec![1], vec![0, 1]] {
        for damage in DAMAGES {
            let vault = Vault::protected(60, 20_000);
            let good = vault.bytes();
            vault.damage(slots.clone(), damage);
            let (lock, mut container) = vault.open();
            assert!(good == vault.bytes(), "they are written back at once");
            // And the vault can be written to.
            container.add(&lock, "b.bin", b"more").unwrap();
        }
    }
}

#[test]
fn an_old_superblock_does_not_come_back() {
    let vault = Vault::protected(60, 20_000);
    let (lock, mut container) = vault.open();
    container.add(&lock, "b.bin", b"more").unwrap();
    drop((lock, container));
    vault.damage([0], Damage::Zeros);
    let damaged = vault.bytes();
    let (lock, header) = open_exclusive(&vault.dir).unwrap();
    let mut on = |_, _| true;
    let result = update(&vault.dir, &lock, &header, Look::Everything, &mut on).unwrap();
    assert_eq!(result, Repaired { pages: 0, lost: 1 });
    assert!(damaged == vault.bytes());
    let repair = Repair::new(&vault.dir, &header.container().vault_id, PAGE);
    let file = File::open(vault.dir.join(CONTAINER_FILE)).unwrap();
    assert!(repair.rebuild_slot(&file, 0).is_none());
}

#[test]
fn changes_are_not_damage() {
    let vault = Vault::protected(100, 100_000);
    let (lock, mut container) = vault.open();
    let old = container.list()[0].id;
    container.add(&lock, "b.bin", &vault.content).unwrap();
    container.delete(&lock, &old).unwrap();
    drop((lock, container));
    let now = vault.bytes();

    assert_eq!(vault.update(Look::Changes(&[])), Repaired::default());
    assert!(now == vault.bytes());
    // The new pages are protected.
    vault.damage(30..39, Damage::Half);
    assert_eq!(
        vault.update(Look::Everything),
        Repaired { pages: 9, lost: 0 }
    );
    assert!(now == vault.bytes());
}

#[test]
fn a_deleted_page_can_not_be_worked_out_after_an_update() {
    let vault = Vault::protected(100, 100_000);
    let old = vault.bytes();
    let (lock, mut container) = vault.open();
    let id = container.list()[0].id;
    let page = container.pages_of(&id)[0];
    container.delete(&lock, &id).unwrap();
    // The next save writes something else over it.
    container.add(&lock, "b.bin", b"new").unwrap();
    drop((lock, container));
    vault.update(Look::Changes(&[]));

    let (_lock, header) = open_exclusive(&vault.dir).unwrap();
    let repair = Repair::new(&vault.dir, &header.container().vault_id, PAGE);
    let file = File::open(vault.dir.join(CONTAINER_FILE)).unwrap();
    let start = page as usize * PAGE as usize;
    let rebuilt = repair.rebuild(&file, page).unwrap();
    assert!(rebuilt == vault.bytes()[start..][..PAGE as usize]);
    assert!(rebuilt != old[start..][..PAGE as usize]);
}

#[test]
fn a_page_that_is_lost_does_not_keep_the_others_from_being_protected() {
    let vault = Vault::protected(46, 40_000);
    // One stripe: after the next save, too much of it is new to repair this.
    let free = {
        let (lock, mut container) = vault.open();
        let used = container.pages_of(&container.list()[0].id);
        let b = container.add(&lock, "b.bin", &[3; 30_000]).unwrap();
        let new = container.pages_of(&b);
        (2..48).find(|page| !used.contains(page) && !new.contains(page))
    };
    vault.damage([free.unwrap()], Damage::Zeros);
    assert_eq!(vault.update(Look::Everything).lost, 1);
    let (_lock, header) = open_exclusive(&vault.dir).unwrap();
    let repair = Repair::new(&vault.dir, &header.container().vault_id, PAGE);
    let file = File::open(vault.dir.join(CONTAINER_FILE)).unwrap();
    assert!(repair.rebuild(&file, free.unwrap()).is_none());
    let others = (0..48).filter(|page| Some(*page) != free);
    assert!(
        others
            .into_iter()
            .all(|page| repair.rebuild(&file, page).is_some())
    );
}

#[test]
fn growing_and_shrinking() {
    let vault = Vault::protected(60, 20_000);
    let (lock, mut container) = vault.open();
    container.grow_to(&lock, 900).unwrap();
    drop((lock, container));
    assert_eq!(vault.update(Look::Changes(&[])), Repaired::default());
    let good = vault.bytes();
    let last = (good.len() / PAGE as usize) as u32 - 1;
    vault.damage([5, 700, last], Damage::Half);
    assert_eq!(vault.update(Look::Everything).pages, 3);
    assert!(good == vault.bytes());

    let (lock, mut container) = vault.open();
    container.compact(&lock).unwrap().unwrap();
    drop((lock, container));
    assert_eq!(vault.update(Look::Changes(&[])), Repaired::default());
    let small = vault.bytes();
    assert!(small.len() < good.len());
    vault.damage([5, 6], Damage::Half);
    assert_eq!(
        vault.update(Look::Everything),
        Repaired { pages: 2, lost: 0 }
    );
    assert!(small == vault.bytes());
}

#[test]
fn an_interrupted_update_goes_on_later() {
    let vault = Vault::new(100, 100_000);
    let good = vault.bytes();
    let (lock, header) = open_exclusive(&vault.dir).unwrap();
    let mut once = |_, _| false;
    let result = update(&vault.dir, &lock, &header, Look::Everything, &mut once);
    assert_eq!(result.unwrap_err().kind(), ErrorKind::Interrupted);
    drop(lock);
    assert_eq!(vault.read(), 0);
    assert_eq!(vault.update(Look::Changes(&[])), Repaired::default());
    vault.damage(20..29, Damage::Zeros);
    assert_eq!(vault.update(Look::Everything).pages, 9);
    assert!(good == vault.bytes());
}

#[test]
fn a_lost_or_damaged_header_comes_back() {
    let vault = Vault::protected(60, 20_000);
    let path = vault.dir.join(HEADER_FILE);
    let good = fs::read(&path).unwrap();
    assert!(has_header(&vault.dir));
    for damaged in [None, Some(vec![]), Some(vec![0; good.len()])] {
        match damaged {
            None => fs::remove_file(&path).unwrap(),
            Some(bytes) => fs::write(&path, bytes).unwrap(),
        }
        assert_eq!(vault.read(), 0);
        assert_eq!(fs::read(&path).unwrap(), good);
    }
}

/// Vault Law 21: the old password must not open the vault with a copy.
#[test]
fn an_old_header_is_kept_nowhere() {
    let vault = Vault::protected(60, 20_000);
    let old = fs::read(vault.dir.join(HEADER_FILE)).unwrap();
    let (lock, container) = vault.open();
    container.change_password(&lock, PW, NEW_PW, None).unwrap();
    drop((lock, container));
    let repair = fs::read(vault.dir.join(REPAIR_FILE)).unwrap();
    assert!(!repair.windows(32).any(|part| part == &old[60..92]));

    fs::remove_file(vault.dir.join(HEADER_FILE)).unwrap();
    let (_lock, header) = open_exclusive(&vault.dir).unwrap();
    assert!(matches!(
        unlock(&header, PW),
        Err(VaultError::WrongPasswordOrCorrupted)
    ));
    assert!(unlock(&header, NEW_PW).is_ok());
}

#[test]
fn a_new_key_forgets_the_old_header_and_pages() {
    let vault = Vault::protected(60, 20_000);
    crate::rekey::rekey(&vault.dir, PW, &mut |_, _| {}).unwrap();
    assert!(!has_header(&vault.dir));
    assert_eq!(vault.read(), 0);
    assert_eq!(vault.update(Look::Changes(&[])), Repaired::default());
    assert!(has_header(&vault.dir));
    let good = vault.bytes();
    vault.damage([0, 1, 7], Damage::Half);
    vault.read();
    vault.update(Look::Everything);
    assert!(good == vault.bytes());
}

#[test]
fn the_file_of_another_vault_is_not_used() {
    let (a, b) = (Vault::protected(60, 20_000), Vault::protected(60, 20_000));
    fs::copy(b.dir.join(REPAIR_FILE), a.dir.join(REPAIR_FILE)).unwrap();
    let good = a.bytes();
    assert_eq!(a.read(), 0);
    assert!(good == a.bytes());
}

#[test]
fn removing_it() {
    let vault = Vault::protected(60, 20_000);
    let (lock, _) = open_exclusive(&vault.dir).unwrap();
    assert!(is_protected(&vault.dir));
    remove(&vault.dir, &lock).unwrap();
    remove(&vault.dir, &lock).unwrap();
    assert!(!is_protected(&vault.dir));
}
