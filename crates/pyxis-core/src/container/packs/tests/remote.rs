//! Pack vaults whose packs are read from somewhere else, which may not answer,
//! or answer with something else.

use super::*;
use crate::KdfParams;
use crate::container::{ContainerChanges, SalvageOptions};
use std::cell::Cell;

/// What the source does with a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    Right,
    Unreachable,
    /// Other bytes, and once again if the page is read again.
    Garbage,
    /// Other bytes, but the right ones after that.
    GarbageOnce,
    Short,
}

/// The packs of the vault folder `dir`, as from a server.
pub(crate) struct Server {
    dir: PathBuf,
    /// What happens with which read. All others are right.
    pub(crate) odd: Mutex<(usize, Answer)>,
    pub(crate) reads: AtomicUsize,
    /// The pages that were read, and how many were said to follow for sure.
    log: Mutex<Vec<(PackPage, Vec<PackPage>, usize)>>,
}

impl Server {
    pub(crate) fn new(dir: &Path) -> Arc<Server> {
        Arc::new(Server {
            dir: dir.to_path_buf(),
            odd: Mutex::new((usize::MAX, Answer::Right)),
            reads: AtomicUsize::new(0),
            log: Mutex::default(),
        })
    }

    /// From the read number `n` on, counted from now, the answer is this.
    pub(crate) fn answer(&self, n: usize, answer: Answer) {
        self.reads.store(0, Ordering::SeqCst);
        *self.odd.lock().unwrap() = (n, answer);
    }
}

impl PackSource for Server {
    fn packs(&self) -> Vec<([u8; 16], u64)> {
        list_files(&self.dir.join(PACKS_DIR), PACK_ENDING).unwrap()
    }

    fn read(&self, page: PackPage, ahead: Ahead<'_>) -> Result<Vec<u8>, SourceError> {
        let entry = (page, ahead.pages().collect(), ahead.needed());
        self.log.lock().unwrap().push(entry);
        let n = self.reads.fetch_add(1, Ordering::SeqCst);
        let (from, answer) = *self.odd.lock().unwrap();
        let path = self.dir.join(PACKS_DIR).join(pack_name(&page.pack));
        let pack = fs::read(path).map_err(|_| SourceError::NotHere)?;
        let start = page.index as usize * PAGE as usize;
        let bytes = pack.get(start..start + PAGE as usize);
        let mut bytes = bytes.ok_or(SourceError::NotHere)?.to_vec();
        match answer {
            Answer::Unreachable if n >= from => return Err(SourceError::Unreachable),
            Answer::Garbage if n >= from => bytes.fill(7),
            Answer::GarbageOnce if n == from => bytes.fill(7),
            Answer::Short if n >= from => bytes.truncate(100),
            _ => {}
        }
        Ok(bytes)
    }

    fn forget(&self, _: PackPage) -> bool {
        true
    }
}

/// The header and the roots of `dir`, which is all that a device has of a
/// vault that is somewhere else.
pub(crate) fn mirror(dir: &Path, to: &Path) {
    let _ = fs::remove_dir_all(to);
    for (name, bytes) in on_disk(dir) {
        if !name.starts_with(PACKS_DIR) {
            put(to, &name, &bytes);
        }
    }
}

pub(crate) fn open_from(mirror: &Path, server: Arc<Server>) -> Result<Vault, ContainerError> {
    let (lock, header) = store::open_exclusive(mirror)?;
    let c = Container::open_from(mirror, unlock(&header, PW)?, &lock, server)?;
    Ok(Vault {
        dir: mirror.to_path_buf(),
        lock,
        c,
    })
}

/// A vault after some changes, and an empty folder to mirror it to.
fn changed_vault(scratch: &Scratch, seed: u64) -> (World, PathBuf, PathBuf) {
    let dir = scratch.dir("server");
    let mut world = World::new(dir.clone(), false, seed);
    for _ in 0..4 {
        world.step();
    }
    let mut vault = world.vault.take().unwrap();
    // More than one pack.
    let long = vault.add("long.bin", &world.dice.bytes(400_000));
    vault.c.set_thumbnail(&vault.lock, &long, JPEG).unwrap();
    vault.add("short.txt", b"short");
    world.want = vault.files();
    world.vault = Some(vault);
    (world, dir, scratch.dir("device"))
}

const JPEG: &[u8] = &[0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 4, 0xff, 0xd9];

#[test]
fn it_reads_the_same_and_only_the_pages_it_needs() {
    let scratch = Scratch::new();
    let (world, dir, device) = changed_vault(&scratch, 1);
    mirror(&dir, &device);
    let server = Server::new(&dir);
    let v = open_from(&device, server.clone()).unwrap();
    assert!(v.c.is_view_only());
    assert_same(&v.files(), &world.want);
    assert!(v.sync().is_complete());
    assert!(!device.join(PACKS_DIR).exists());

    // A part of the long file: just its pages, and what comes after them.
    let id = v.c.id_by_name("long.bin").unwrap();
    let pages = v.c.lookup(&id).unwrap().pages.clone();
    let room = data_room(PAGE) as u64;
    server.log.lock().unwrap().clear();
    v.c.read_range(&id, 3 * room + 1, 2 * room).unwrap();
    let log = std::mem::take(&mut *server.log.lock().unwrap());
    let want = |range: std::ops::Range<usize>| -> Vec<PackPage> {
        pages[range].iter().map(PackPage::from).collect()
    };
    assert_eq!(log.len(), 3);
    for (i, (page, ahead, needed)) in log.into_iter().enumerate() {
        assert_eq!(vec![page], want(3 + i..4 + i));
        assert_eq!(ahead, want(4 + i..pages.len()));
        assert_eq!(needed, 2 - i);
    }
}

#[test]
fn a_server_that_does_not_answer_is_not_a_damaged_or_an_old_vault() {
    let scratch = Scratch::new();
    let (world, dir, device) = changed_vault(&scratch, 2);
    let server = Server::new(&dir);
    mirror(&dir, &device);
    let mut n = 0;
    let v = loop {
        server.answer(n, Answer::Unreachable);
        match open_from(&device, server.clone()) {
            Err(ContainerError::Unreachable) => n += 1,
            Err(e) => panic!("{e}"),
            Ok(v) => break v,
        }
    };
    assert!(n > 0);
    // It was open before the connection broke.
    server.answer(0, Answer::Unreachable);
    let id = v.c.id_by_name("long.bin").unwrap();
    assert!(matches!(v.c.read(&id), Err(ContainerError::Unreachable)));
    assert!(matches!(
        v.c.thumbnail(&id),
        Err(ContainerError::Unreachable)
    ));
    server.answer(0, Answer::Right);
    assert_same(&v.files(), &world.want);
}

#[test]
fn what_is_not_right_is_read_once_more_and_never_given_out() {
    let scratch = Scratch::new();
    let (world, dir, device) = changed_vault(&scratch, 3);
    mirror(&dir, &device);
    let server = Server::new(&dir);
    let v = open_from(&device, server.clone()).unwrap();
    let id = v.c.id_by_name("long.bin").unwrap();
    let data = world.want["long.bin"].0.clone().unwrap();
    server.answer(5, Answer::GarbageOnce);
    assert!(*v.c.read(&id).unwrap() == data);
    server.answer(5, Answer::Garbage);
    let result = v.c.read(&id);
    assert!(matches!(
        result,
        Err(ContainerError::Vault(_) | ContainerError::Damaged(_))
    ));
    server.answer(5, Answer::Short);
    assert!(matches!(v.c.read(&id), Err(ContainerError::NotHere)));
}

#[test]
fn a_pack_that_is_not_there_is_missing() {
    let scratch = Scratch::new();
    let (_, dir, device) = changed_vault(&scratch, 4);
    mirror(&dir, &device);
    let v = open_from(&device, Server::new(&dir)).unwrap();
    let id = v.c.id_by_name("long.bin").unwrap();
    let page = &v.c.lookup(&id).unwrap().pages[0];
    fs::remove_file(dir.join(PACKS_DIR).join(pack_name(&page.instance))).unwrap();
    assert!(v.sync().missing.contains(&id));
    assert!(matches!(v.c.read(&id), Err(ContainerError::NotHere)));
}

#[test]
fn it_cannot_be_changed() {
    let scratch = Scratch::new();
    let (world, dir, device) = changed_vault(&scratch, 5);
    // What another device has saved without knowing of the last change.
    let other = scratch.dir("other");
    for (name, bytes) in on_disk(&dir) {
        put(&other, &name, &bytes);
    }
    world.vault.unwrap().add("here", b"1");
    Vault::open(&other).add("there", b"2");
    for (name, bytes) in on_disk(&other) {
        put(&dir, &name, &bytes);
    }

    mirror(&dir, &device);
    let before = (on_disk(&dir), on_disk(&device));
    let mut v = open_from(&device, Server::new(&dir)).unwrap();
    assert_eq!(v.sync().others, 1);
    let (id, lock) = (v.c.id_by_name("long.bin").unwrap(), &v.lock);
    let c = &mut v.c;
    let kdf = Some(KdfParams {
        mem_kib: 64,
        iterations: 1,
        parallelism: 1,
    });
    let header = store::read_header(&device).unwrap();
    let dest = scratch.dir("copy");
    let refused = Cell::new(0);
    let check = |result: Result<(), ContainerError>| {
        assert!(
            matches!(result, Err(ContainerError::ViewOnly)),
            "{result:?}"
        );
        refused.set(refused.get() + 1);
    };
    let no = || false;
    check(c.add(lock, "new", b"new").map(drop));
    check(
        c.add_batch(lock, &mut Batch(vec![("new".into(), 1, vec![1])]))
            .map(drop),
    );
    check(c.stream_begin(lock, "new", None).map(drop));
    check(c.stream_begin(lock, "long.bin", Some(&id)).map(drop));
    check(c.mkdir(lock, "new").map(drop));
    check(c.rename(lock, &id, "new"));
    check(c.copy(lock, &id, "new").map(drop));
    check(c.apply_changes(lock, ContainerChanges::default()).map(drop));
    check(c.replace_content(lock, &id, b"new"));
    check(c.set_thumbnail(lock, &id, JPEG));
    check(c.update_tags(lock, |tags| tags.add(&[id], "new")).map(drop));
    check(c.delete(lock, &id));
    check(c.delete_tree(lock, "a").map(drop));
    check(c.delete_expired(lock).map(drop));
    check(c.cleanup_plan().map(drop));
    check(c.compact_packs(lock, true, &mut |_, _| {}, &no));
    check(
        c.change_password(lock, PW, b"another password", kdf)
            .map(drop),
    );
    check(c.write_updated_header(lock, &header, &header));
    // These would read all of it.
    check(c.check(&mut |_, _| {}, &no).map(drop));
    let options = SalvageOptions::default();
    check(c.salvage(&dest, PW, options, &mut |_, _| {}, &no).map(drop));
    let layout = Layout::SingleFile;
    check((c.convert(&dest, PW, None, layout, None, &mut |_, _| {}, &no)).map(drop));
    check(c.save_copy(&header, &dest, &mut |_, _| {}, &no));
    let mut merged = c.merge_other_states(lock, &no);
    assert!(merged.merged.is_empty());
    check(Err(merged.left.remove(0)));
    assert_eq!(refused.get(), 23);
    drop(v);
    assert!((on_disk(&dir), on_disk(&device)) == before);
    assert!(!dest.exists());
}
