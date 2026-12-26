//! New vaults whose packs somebody else stores.

use super::*;

/// Keeps the packs it gets, up to the call number `fails_at`.
struct Store {
    packs: Mutex<BTreeMap<PackId, Vec<u8>>>,
    calls: AtomicUsize,
    fails_at: usize,
}

impl Store {
    fn new(fails_at: usize) -> Arc<Store> {
        Arc::new(Store {
            packs: Mutex::default(),
            calls: AtomicUsize::new(0),
            fails_at,
        })
    }

    fn call(&self) -> Result<(), ContainerError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) < self.fails_at {
            Ok(())
        } else {
            Err(ContainerError::Unreachable)
        }
    }

    fn len(&self) -> u64 {
        let packs = self.packs.lock().unwrap();
        packs.values().map(|bytes| bytes.len() as u64).sum()
    }
}

impl PackTarget for Store {
    fn write(&self, id: PackId, bytes: Vec<u8>) -> Result<(), ContainerError> {
        self.call()?;
        let old = self.packs.lock().unwrap().insert(id, bytes);
        assert!(old.is_none(), "a pack was written twice");
        Ok(())
    }

    fn finish(&self) -> Result<(), ContainerError> {
        self.call()
    }
}

/// An ordinary vault in `dir` with `len` bytes in one of its files.
fn single_file(dir: &Path, len: usize) -> Container {
    let alg = Algorithm::Aes256Gcm;
    let (_h, _k, lock, mut c) = Container::create_for_tests(dir, PW, alg, PAGE, 256).unwrap();
    c.set_auto_grow(true);
    c.mkdir(&lock, "folder").unwrap();
    c.add(&lock, "folder/note.txt", b"note").unwrap();
    let film = c.add(&lock, "film.mp4", &Dice(3).bytes(len)).unwrap();
    c.set_thumbnail(&lock, &film, b"small").unwrap();
    c
}

fn convert_to(
    c: &mut Container,
    dir: &Path,
    store: &Arc<Store>,
    hide_used: bool,
) -> Result<(), ContainerError> {
    let layout = Layout::Packs { hide_used };
    let store = store.clone();
    let made = c.convert_to(dir, store, PW, None, layout, None, &mut |_, _| {}, &|| {
        false
    });
    made.map(drop)
}

#[test]
fn a_vault_can_be_made_without_its_packs_in_the_folder() {
    let scratch = Scratch::new();
    // With and without the padding that the empty vault already has.
    for (len, hide_used) in [(0, true), (0, false), (900_000, true), (900_000, false)] {
        let mut c = single_file(&scratch.dir(&format!("one {len} {hide_used}")), len);
        let dir = scratch.dir(&format!("new {len} {hide_used}"));
        let store = Store::new(usize::MAX);
        convert_to(&mut c, &dir, &store, hide_used).unwrap();

        let here = on_disk(&dir);
        let roots = here.keys().filter(|name| name.starts_with(ROOTS_DIR));
        assert_eq!(roots.count(), 1, "{here:?}");
        assert_eq!(here.len(), 2, "{here:?}");
        assert!(here.contains_key(HEADER_FILE));

        for (id, bytes) in store.packs.lock().unwrap().iter() {
            put(&dir, &format!("{PACKS_DIR}/{}", pack_name(id)), bytes);
        }
        let new = Vault::open(&dir);
        assert_same(&new.files(), &files(&c));
        assert!(new.sync().is_complete());
        // Nothing that the vault does not have was stored.
        let listed: HashSet<PackId> = new.table().list.iter().map(|pack| pack.id).collect();
        assert_eq!(
            listed,
            store.packs.lock().unwrap().keys().copied().collect()
        );
        let expected = c.converted_len(hide_used, PAGE).unwrap();
        assert!(store.len().abs_diff(expected) <= expected / 3 + 64 * 1024);
    }
}

#[test]
fn a_new_vault_that_nobody_stores_is_not_made() {
    let scratch = Scratch::new();
    let mut c = single_file(&scratch.dir("one"), 900_000);
    let dir = scratch.dir("new");
    let store = Store::new(usize::MAX);
    convert_to(&mut c, &dir, &store, true).unwrap();
    let calls = store.calls.load(Ordering::SeqCst);
    fs::remove_dir_all(&dir).unwrap();
    for fails_at in 0..calls {
        let made = convert_to(&mut c, &dir, &Store::new(fails_at), true);
        assert!(matches!(made, Err(ContainerError::Unreachable)), "{made:?}");
        assert!(!dir.exists());
    }
}
