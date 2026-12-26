//! Writing or deleting fails, the disk is full, or a sync app replaces a file
//! while the vault is open.

use super::*;
use crate::container::stream::StreamId;

/// Failures of the files of a pack vault, in this thread.
pub(in crate::container::packs) mod fault {
    use std::cell::Cell;
    use std::io;
    use std::path::Path;

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) enum Fault {
        /// Nothing is written.
        Missing,
        /// Written, but it can't be said whether it stays.
        Unconfirmed,
        /// The same, and nothing can be deleted.
        Undeletable,
    }

    thread_local! {
        /// What happens after how many more files.
        static NEXT: Cell<Option<(usize, Fault)>> = const { Cell::new(None) };
        static CAN_DELETE: Cell<bool> = const { Cell::new(true) };
    }

    pub(super) fn set(next: Option<(usize, Fault)>) {
        NEXT.set(next);
        CAN_DELETE.set(!next.is_some_and(|(_, fault)| fault == Fault::Undeletable));
    }

    /// `path` was just written.
    pub(in crate::container::packs) fn after_writing(path: &Path) -> io::Result<()> {
        let Some((left, fault)) = NEXT.get() else {
            return Ok(());
        };
        if left > 0 {
            NEXT.set(Some((left - 1, fault)));
            return Ok(());
        }
        NEXT.set(None);
        if fault == Fault::Missing {
            std::fs::remove_file(path)?;
        }
        Err(io::Error::other("a pretended fault"))
    }

    pub(in crate::container::packs) fn can_delete() -> bool {
        CAN_DELETE.get()
    }
}

use fault::Fault;

struct Open {
    sid: StreamId,
    name: String,
    data: Vec<u8>,
    replaces: bool,
}

/// Changes a vault while files can't be written or deleted. Whatever fails,
/// everything that the vault said was saved is there.
fn change_with_faults(seed: u64) {
    let scratch = Scratch::new();
    let mut dice = Dice(seed);
    let mut vault = Some(Vault::create(scratch.dir("vault"), seed.is_multiple_of(2)));
    // The content of each file by its name.
    let mut want: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut open: Vec<Open> = Vec::new();
    // A change that failed may be another state then.
    let mut can_be_split = false;
    for step in 0..40 {
        let v = vault.as_mut().unwrap();
        let old = (v.c.list().iter())
            .map(|e| (e.name.clone(), e.id))
            .nth(dice.roll(want.len() + 1));
        let len = [0, 260_000, 246_528, 20_000, 3000, 10][dice.roll(6)];
        let (name, data) = (format!("file {step}"), dice.bytes(len));
        if dice.roll(3) == 0 {
            let kinds = [Fault::Missing, Fault::Unconfirmed, Fault::Undeletable];
            let fault = kinds[dice.roll(3)];
            fault::set(Some((dice.roll(4), fault)));
            can_be_split |= fault == Fault::Undeletable;
        }
        let Vault { c, lock, .. } = v;
        match (dice.roll(10), old) {
            (0, _) => {
                let sizes = [150_000, 90_000, 5000, 1];
                let items: Vec<_> = (sizes.into_iter().enumerate())
                    .map(|(i, len)| (format!("{name}.{i}"), len as u64, dice.bytes(len)))
                    .collect();
                let mut batch = Batch(items);
                let out = c.add_batch(lock, &mut batch).unwrap();
                for (status, (name, _, data)) in out.statuses.iter().zip(batch.0) {
                    if let BatchAddStatus::Added(_) = status {
                        want.insert(name, data);
                    }
                }
            }
            (1 | 2, old) => {
                let is_free = |old: &(String, EntryId)| open.iter().all(|s| s.name != old.0);
                let old = old.filter(|old| step % 2 == 0 && is_free(old));
                let (name, id) = old.map_or((name, None), |(name, id)| (name, Some(id)));
                if let Ok(sid) = c.stream_begin(lock, &name, id.as_ref()) {
                    open.push(Open {
                        sid,
                        name,
                        data: Vec::new(),
                        replaces: id.is_some(),
                    });
                }
            }
            (3 | 4, _) if !open.is_empty() => {
                let at = dice.roll(open.len());
                match c.stream_write(lock, open[at].sid, &data) {
                    Ok(()) => open[at].data.extend_from_slice(&data),
                    Err(_) => drop(open.remove(at)),
                }
            }
            (5 | 6, _) if !open.is_empty() => {
                let stream = open.remove(dice.roll(open.len()));
                if c.stream_finish(lock, stream.sid).is_ok() {
                    assert!(stream.replaces || !want.contains_key(&stream.name));
                    want.insert(stream.name, stream.data);
                }
            }
            (7, Some((old, id))) => {
                if c.replace_content(lock, &id, &data).is_ok() {
                    want.insert(old, data);
                }
            }
            (8, Some((old, id))) => {
                if c.delete(lock, &id).is_ok() {
                    want.remove(&old);
                }
            }
            (9, Some((_, id))) => {
                let _ = c.try_set_thumbnails(lock, &[(id, vec![7; 3000])]);
            }
            _ => {
                if c.add(lock, &name, &data).is_ok() {
                    want.insert(name, data);
                }
            }
        }
        fault::set(None);

        let check = |v: &Vault| {
            let have: BTreeMap<_, _> = (v.files().into_iter())
                .map(|(name, file)| (name, file.0.expect("data of a file is gone")))
                .collect();
            assert!(have == want, "step {step} of seed {seed}");
        };
        check(vault.as_ref().unwrap());
        if dice.roll(6) == 0 {
            open.clear();
            vault = vault.map(Vault::reopen);
            if !can_be_split {
                check(vault.as_ref().unwrap());
                assert!(vault.as_ref().unwrap().sync().is_complete());
            }
            // What is open now is where it goes on.
            want = (vault.as_ref().unwrap().files().into_iter())
                .map(|(name, file)| (name, file.0.expect("data of a file is gone")))
                .collect();
        }
    }
}

proptest! {
    #![proptest_config(Config { cases: Config::default().cases.div_ceil(10), failure_persistence: None, ..Config::default() })]

    #[test]
    fn what_was_saved_is_there_whatever_fails(seed in any::<u64>()) {
        change_with_faults(seed);
    }
}

#[test]
fn a_batch_is_not_saved_without_a_pack_that_failed() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    v.add("before", b"before");
    let before = on_disk(&v.dir);
    let room = data_room(PAGE);
    // The pack that fails is full in the middle of the second one, and has all
    // of the first one.
    let items = || {
        let sizes = [("one", 200 * room), ("two", 100 * room), ("three", 1)];
        Batch(
            (sizes.into_iter())
                .map(|(name, len)| (name.to_owned(), len as u64, vec![1; len]))
                .collect(),
        )
    };
    fault::set(Some((0, Fault::Missing)));
    let out = v.c.add_batch(&v.lock, &mut items()).unwrap();
    assert!(out.error.is_some());
    let is_added = |status: &BatchAddStatus| matches!(status, BatchAddStatus::Added(_));
    assert!(!out.statuses.iter().any(is_added));
    assert!(on_disk(&v.dir) == before, "something is left");

    let out = v.c.add_batch(&v.lock, &mut items()).unwrap();
    assert!(out.error.is_none() && out.statuses.iter().all(is_added));
    let v = v.reopen();
    assert!(v.sync().is_complete());
    assert_eq!(v.files().len(), 4);
}

#[test]
fn space_is_checked_before_anything_is_read() {
    let scratch = Scratch::new();
    let dir = scratch.dir("vault");
    let alg = Algorithm::XChaCha20Poly1305;
    let large = scratch.dir("large");
    let (_h, _k, lock, mut c) =
        Container::create_packs_for_tests(&large, PW, alg, MAX_PACK_PAGE_SIZE, false).unwrap();
    let mut add = |size| c.add_from_reader(&lock, "big", size, &mut std::io::empty());
    let too_large = add(4 << 40).unwrap_err();
    assert!(too_large.to_string().contains("4 TiB"), "{too_large}");
    // It could have this much, but the disk has not.
    let refused = add(3 << 40).unwrap_err();
    assert!(matches!(refused, ContainerError::NoDiskSpace), "{refused}");

    let (_h, _k, lock, mut c) =
        Container::create_packs_for_tests(&dir, PW, alg, PACK_PAGE_SIZE, false).unwrap();
    let before = on_disk(&dir);
    // Reading it would be another error.
    let mut add = |size| c.add_from_reader(&lock, "big", size, &mut std::io::empty());
    let too_large = add(1 << 40).unwrap_err();
    assert!(too_large.to_string().contains("than 1 TiB"), "{too_large}");
    let more_than_free = crate::container::available_disk_bytes(&dir).unwrap() + (1 << 34);
    if more_than_free < 900 << 30 {
        let full = add(more_than_free).unwrap_err();
        assert!(matches!(full, ContainerError::NoDiskSpace), "{full}");
        let mut batch = Batch(vec![
            ("small".into(), 1, vec![1]),
            ("big".into(), more_than_free, Vec::new()),
            ("never".into(), 1, vec![1]),
        ]);
        let out = c.add_batch(&lock, &mut batch).unwrap();
        assert!(matches!(
            &out.statuses[..],
            [
                BatchAddStatus::Added(_),
                BatchAddStatus::Failed(ContainerError::NoDiskSpace),
                BatchAddStatus::NotRun
            ]
        ));
    } else {
        assert!(on_disk(&dir) == before);
    }
}

/// A reader accepts only so many pages, so nothing may be saved with more.
#[test]
fn a_vault_does_not_get_too_large_to_be_read() {
    let last = (MAX_PAGES / MAX_PACK_PAGES as usize) as u32;
    for hide_used in [false, true] {
        // Room for a small change, and for nothing.
        for (packs, can_delete) in [(last - last / 100, true), (last, false)] {
            let scratch = Scratch::new();
            let mut v = Vault::create(scratch.dir("vault"), hide_used);
            let id = v.add("before.txt", b"before");
            v.add("other.txt", b"other");
            // As if many files had been replaced, long ago and just now.
            let replace_many = |v: &mut Vault, since: i64| {
                for n in 0..packs {
                    let mut id = [9; 16];
                    id[..4].copy_from_slice(&n.to_le_bytes());
                    id[4..12].copy_from_slice(&i64::to_le_bytes(since));
                    v.c.index.packs.list.push(PackInfo {
                        id,
                        pages: MAX_PACK_PAGES,
                        state: PackState::Retired { since },
                    });
                }
            };
            replace_many(&mut v, 1);
            v.add("between.txt", b"between");
            replace_many(&mut v, now());
            let refused = v.c.add(&v.lock, "after.txt", b"after").unwrap_err();
            assert!(refused.to_string().contains("this large"), "{refused}");
            assert_eq!(v.c.delete(&v.lock, &id).is_ok(), can_delete);
            let v = v.reopen();
            assert!(v.sync().is_complete(), "{packs} packs, {hide_used}");
            assert_eq!(v.files().contains_key("before.txt"), !can_delete);
        }
    }
}

#[test]
fn a_pack_that_arrives_while_the_vault_is_open_can_be_read() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let id = v.add("a.txt", &[5; 9000]);
    v.add("later.txt", b"later"); // the index is in another pack now
    let (path, _) = v.c.pack_pages_for_test(&id)[0].clone();
    let whole = fs::read(&path).unwrap();
    // Half of it is here, or a file of the full length without its content.
    let begun = [whole[..1500].to_vec(), vec![0; whole.len()]];
    for (n, begun) in begun.iter().enumerate() {
        fs::write(&path, begun).unwrap();
        v = v.reopen();
        let refused = v.c.read(&id).unwrap_err();
        assert_eq!(matches!(refused, ContainerError::NotHere), n == 0);
        // The sync app puts the complete one in its place.
        let temp = path.with_extension("tmp");
        fs::write(&temp, &whole).unwrap();
        fs::rename(&temp, &path).unwrap();
        v.c.check_saved(&id).unwrap();
        assert_eq!(v.c.read(&id).unwrap().len(), 9000);
    }
}

#[test]
fn a_file_is_only_saved_if_the_vault_can_be_opened() {
    let scratch = Scratch::new();
    let mut v = Vault::create(scratch.dir("vault"), false);
    let id = v.add("a.txt", &[1; LONG]);
    v.add("later.txt", b"later");
    v.c.check_saved(&id).unwrap();
    let index_pack = v.c.index_pages[0].instance;
    let data_pack = v.c.lookup(&id).unwrap().pages[0].instance;
    assert!(index_pack != data_pack);
    let pack = |id| v.c.disk.packs().unwrap().pack_path(&id);
    for path in [v.c.root_path_for_test(), pack(index_pack), pack(data_pack)] {
        let bytes = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let refused = v.c.check_saved(&id);
        assert!(matches!(refused, Err(ContainerError::NotHere)));
        fs::write(&path, bytes).unwrap();
        v.c.check_saved(&id).unwrap();
    }
}
