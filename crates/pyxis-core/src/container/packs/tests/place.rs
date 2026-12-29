//! Pack vaults that are changed on a server, whose connection may break.

use super::remote::{Answer, Server, mirror};
use super::*;
use crate::KdfParams;
use crate::container::{ContainerChanges, PackPlace};

/// What becomes of a file that is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    None,
    /// It is not written.
    Refused,
    /// A part of it is.
    Cut,
    /// It is written, but nobody hears of it.
    LostAnswer,
    /// It seems not to be written, but is some time later.
    Late,
}

impl Fault {
    pub(crate) const ALL: [Fault; 5] = [
        Fault::None,
        Fault::Refused,
        Fault::Cut,
        Fault::LostAnswer,
        Fault::Late,
    ];
}

/// The vault folder `dir`, as on a server where files can be written. Packs
/// are only sent when somebody waits for them.
pub(crate) struct Shore {
    server: Arc<Server>,
    dir: PathBuf,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    waiting: Vec<([u8; 16], Vec<u8>)>,
    late: Vec<(PathBuf, Vec<u8>)>,
    /// So many files are still written. Then this happens to one, and all
    /// others are refused.
    fault: Option<(usize, Fault)>,
    is_broken: bool,
}

const GONE: ContainerError = ContainerError::Unreachable;

impl Shore {
    pub(crate) fn new(dir: &Path) -> Arc<Shore> {
        Arc::new(Shore {
            server: Server::new(dir),
            dir: dir.to_path_buf(),
            state: Mutex::default(),
        })
    }

    /// From now on, this happens after `n` more files.
    pub(crate) fn fail(&self, n: usize, fault: Fault) {
        let mut state = self.state.lock().unwrap();
        state.fault = (fault != Fault::None).then_some((n, fault));
        state.is_broken = false;
    }

    /// What is late arrives.
    pub(crate) fn settle(&self) {
        for (path, bytes) in std::mem::take(&mut self.state.lock().unwrap().late) {
            fs::write(path, bytes).unwrap();
        }
    }

    fn send(&self, state: &mut State, path: PathBuf, bytes: &[u8]) -> Result<(), ContainerError> {
        if state.is_broken {
            return Err(GONE);
        }
        let fault = match &mut state.fault {
            Some((0, fault)) => *fault,
            Some((n, _)) => {
                *n -= 1;
                Fault::None
            }
            None => Fault::None,
        };
        state.is_broken = fault != Fault::None;
        match fault {
            Fault::None => fs::write(path, bytes)?,
            Fault::Refused => return Err(GONE),
            Fault::Cut => {
                fs::write(path, &bytes[..bytes.len() / 2])?;
                return Err(GONE);
            }
            Fault::LostAnswer => {
                fs::write(path, bytes)?;
                return Err(GONE);
            }
            Fault::Late => {
                state.late.push((path, bytes.to_vec()));
                return Err(GONE);
            }
        }
        Ok(())
    }

    fn pack(&self, id: &[u8; 16]) -> PathBuf {
        self.dir.join(PACKS_DIR).join(pack_name(id))
    }
}

impl PackSource for Shore {
    fn packs(&self) -> Vec<([u8; 16], u64)> {
        self.server.packs()
    }

    fn read(&self, page: PackPage, ahead: Ahead<'_>) -> Result<Vec<u8>, SourceError> {
        self.server.read(page, ahead)
    }

    fn forget(&self, page: PackPage) -> bool {
        self.server.forget(page)
    }
}

impl PackPlace for Shore {
    fn write_pack(&self, id: [u8; 16], bytes: Vec<u8>) -> Result<(), ContainerError> {
        self.state.lock().unwrap().waiting.push((id, bytes));
        Ok(())
    }

    fn wait_for(&self, packs: &[[u8; 16]]) -> Result<(), ContainerError> {
        let mut state = self.state.lock().unwrap();
        for (id, bytes) in std::mem::take(&mut state.waiting) {
            self.send(&mut state, self.pack(&id), &bytes)?;
        }
        let is_here = |id: &[u8; 16]| self.pack(id).exists();
        packs.iter().all(is_here).then_some(()).ok_or(GONE)
    }

    fn write_root(&self, id: [u8; 16], bytes: &[u8]) -> Result<(), ContainerError> {
        let path = self.dir.join(ROOTS_DIR).join(root_name(&id));
        self.send(&mut self.state.lock().unwrap(), path, bytes)
    }

    fn delete_root(&self, id: [u8; 16]) -> bool {
        let state = self.state.lock().unwrap();
        let path = self.dir.join(ROOTS_DIR).join(root_name(&id));
        !state.is_broken && fs::remove_file(path).is_ok()
    }

    fn delete_pack(&self, id: [u8; 16]) {
        let mut state = self.state.lock().unwrap();
        state.waiting.retain(|(waiting, _)| *waiting != id);
        if !state.is_broken {
            let _ = fs::remove_file(self.pack(&id));
        }
    }

    fn read_header(&self) -> Result<Vec<u8>, ContainerError> {
        if self.state.lock().unwrap().is_broken {
            return Err(GONE);
        }
        Ok(fs::read(self.dir.join(HEADER_FILE))?)
    }
}

pub(crate) fn open_in(mirror: &Path, shore: Arc<Shore>) -> Result<Vault, ContainerError> {
    let (lock, header) = store::open_exclusive(mirror)?;
    let c = Container::open_in(mirror, unlock(&header, PW)?, &lock, shore)?;
    Ok(Vault {
        dir: mirror.to_path_buf(),
        lock,
        c,
    })
}

impl Vault {
    pub(crate) fn try_add(&mut self, name: &str, data: &[u8]) -> Result<EntryId, ContainerError> {
        self.c.add(&self.lock, name, data)
    }

    pub(crate) fn merge_others(&mut self) {
        let done = self.c.merge_other_states(&self.lock, &|| false);
        assert!(done.left.is_empty(), "{:?}", done.left);
    }
}

fn a_vault(scratch: &Scratch, hide_used: bool, seed: u64) -> (World, PathBuf, PathBuf) {
    let dir = scratch.dir("server");
    let mut world = World::new(dir.clone(), hide_used, seed);
    for _ in 0..4 {
        world.step();
    }
    world.vault = None;
    (world, dir, scratch.dir("device"))
}

#[test]
fn all_changes_are_made_there_and_old_files_stay_as_they_are() {
    for seed in 0..12 {
        let scratch = Scratch::new();
        let (mut world, dir, device) = a_vault(&scratch, seed % 2 == 0, seed);
        mirror(&dir, &device);
        world.vault = Some(open_in(&device, Shore::new(&dir)).unwrap());
        assert!(!world.vault().c.is_view_only());
        for _ in 0..12 {
            let before = on_disk(&dir);
            world.step();
            let after = on_disk(&dir);
            for (name, bytes) in &before {
                // Only padding is ever deleted.
                assert!(after.get(name).is_none_or(|now| now == bytes), "{name}");
            }
            // All of it is there after each change, also for others.
            let copy = scratch.dir("copy");
            let _ = fs::remove_dir_all(&copy);
            for (name, bytes) in &after {
                put(&copy, name, bytes);
            }
            let v = Vault::open(&copy);
            assert_same(&v.files(), &world.want);
            assert!(v.sync().is_complete());
        }
        assert!(!device.join(PACKS_DIR).exists());
        let v = world.vault.take().unwrap();
        assert_same(&v.files(), &world.want);
    }
}

#[test]
fn after_a_save_that_failed_the_next_one_works() {
    for fault in &Fault::ALL[1..] {
        for n in 0..4 {
            let scratch = Scratch::new();
            let (mut world, dir, device) = a_vault(&scratch, false, 7);
            mirror(&dir, &device);
            let shore = Shore::new(&dir);
            let mut v = open_in(&device, shore.clone()).unwrap();
            shore.fail(n, *fault);
            let long = vec![3; 300_000]; // two packs
            let first = v.try_add("first", &long);
            assert_eq!(first.is_ok(), n > 2, "{fault:?} after {n}");
            shore.fail(0, Fault::None);
            v.add("second", b"2");
            drop(v);
            shore.settle();

            world
                .want
                .insert("second".into(), (Some(b"2".to_vec()), None, Vec::new()));
            let mut v = Vault::open(&dir);
            v.merge_others();
            let mut found = v.files();
            // Nobody can know whether a root was stored if the answer is lost.
            let is_unsure = n == 2 && matches!(fault, Fault::LostAnswer | Fault::Late);
            match found.remove("first") {
                Some(file) => {
                    assert!(first.is_ok() || is_unsure, "{fault:?} after {n}");
                    assert!(file.0 == Some(long));
                }
                None => assert!(first.is_err() && !is_unsure, "{fault:?} after {n}"),
            }
            assert_same(&found, &world.want);
        }
    }
}

#[test]
fn nothing_is_saved_for_a_key_that_the_vault_has_no_more() {
    let scratch = Scratch::new();
    let (_, dir, device) = a_vault(&scratch, false, 3);
    mirror(&dir, &device);
    let mut v = open_in(&device, Shore::new(&dir)).unwrap();
    // Another vault is there now.
    let other = Vault::create(scratch.dir("other"), false);
    fs::copy(other.dir.join(HEADER_FILE), dir.join(HEADER_FILE)).unwrap();
    let before = on_disk(&dir);
    let result = v.try_add("new", b"new");
    assert!(matches!(result, Err(ContainerError::ChangedOnDisk)));
    assert!(on_disk(&dir) == before);
}

#[test]
fn what_needs_all_of_it_or_changes_an_old_file_is_refused() {
    let scratch = Scratch::new();
    let (_, dir, device) = a_vault(&scratch, false, 5);
    mirror(&dir, &device);
    let before = (on_disk(&dir), on_disk(&device));
    let mut v = open_in(&device, Shore::new(&dir)).unwrap();
    let (c, lock) = (&mut v.c, &v.lock);
    let header = store::read_header(&device).unwrap();
    let kdf = Some(KdfParams {
        mem_kib: 64,
        iterations: 1,
        parallelism: 1,
    });
    let no = || false;
    let dest = scratch.dir("copy");
    let check = |result: Result<(), ContainerError>| {
        assert!(
            matches!(result, Err(ContainerError::ViewOnly)),
            "{result:?}"
        );
    };
    check(c.delete_expired(lock).map(drop));
    check(c.cleanup_plan().map(drop));
    check(c.compact_packs(lock, true, &mut |_, _| {}, &no));
    check(
        c.change_password(lock, PW, b"another password", kdf)
            .map(drop),
    );
    check(c.write_updated_header(lock, &header, &header));
    check(c.check(&mut |_, _| {}, &no).map(drop));
    let options = SalvageOptions::default();
    check(c.salvage(&dest, PW, options, &mut |_, _| {}, &no).map(drop));
    let layout = Layout::SingleFile;
    check(
        c.convert(&dest, PW, None, layout, None, &mut |_, _| {}, &no)
            .map(drop),
    );
    check(c.save_copy(&header, &dest, &mut |_, _| {}, &no));
    // A change that changes nothing is not refused.
    c.apply_changes(lock, ContainerChanges::default()).unwrap();
    drop(v);
    assert!((on_disk(&dir), on_disk(&device)) == before);
    assert!(!dest.exists());
}

#[test]
fn it_does_not_take_a_server_that_is_away_for_a_vault_without_files() {
    let scratch = Scratch::new();
    let (world, dir, device) = a_vault(&scratch, false, 9);
    mirror(&dir, &device);
    let shore = Shore::new(&dir);
    let mut v = open_in(&device, shore.clone()).unwrap();
    shore.server.answer(0, Answer::Unreachable);
    shore.fail(0, Fault::Refused);
    assert!(matches!(
        v.try_add("new", b"new"),
        Err(ContainerError::Unreachable)
    ));
    shore.server.answer(0, Answer::Right);
    drop(v);
    assert_same(&Vault::open(&dir).files(), &world.want);
}
