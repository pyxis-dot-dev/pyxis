use super::*;
use crate::DrainOps;
use crate::providers::{EventSink, HostProviders};
use pyxis_core::container::Container;
use pyxis_core::store::{CONTAINER_FILE, HEADER_FILE};
use pyxis_core::vault::{Algorithm, EntryId};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;
use zeroize::Zeroizing;

const PASSWORD: &str = "protect-test-pass";
const PAGE: usize = 4096;

#[derive(Default)]
struct Notices(Mutex<Vec<(u64, u64)>>);

impl EventSink for Notices {
    fn vault_repaired(&self, pages: u64, lost: u64) {
        guard(&self.0).push((pages, lost));
    }
}

struct Setup {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    svc: Arc<AppService>,
    notices: Arc<Notices>,
    file: EntryId,
}

impl Setup {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("Photos");
        let notices = Arc::new(Notices::default());
        let svc = AppService::new(HostProviders {
            events: notices.clone(),
            ..HostProviders::default()
        });
        let (_, key, lock, mut container) = Container::create_for_tests(
            &dir,
            PASSWORD.as_bytes(),
            Algorithm::DEFAULT,
            PAGE as u32,
            64,
        )
        .unwrap();
        let file = container.add(&lock, "a.bin", &content()).unwrap();
        svc.install_session(
            Session::new(dir.clone(), key, lock, container),
            DrainOps::No,
        );
        Self {
            _tmp: tmp,
            dir,
            svc,
            notices,
            file,
        }
    }

    fn session(&self) -> Arc<Session> {
        self.svc.current_session().unwrap()
    }

    fn view(&self) -> ProtectionView {
        self.svc.vault_details().unwrap().protection.unwrap()
    }

    fn wait_until_up_to_date(&self) {
        let start = Instant::now();
        while !self.view().up_to_date {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "{:?}",
                self.view()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn unlock(&self) {
        self.svc.set_pending_folder(self.dir.clone()).unwrap();
        self.svc.unlock(Zeroizing::new(PASSWORD.into())).unwrap();
    }

    fn read(&self) -> Vec<u8> {
        self.session()
            .with_container(|c| c.read(&self.file).unwrap().to_vec())
            .unwrap()
    }

    fn bytes(&self) -> Vec<u8> {
        fs::read(self.dir.join(CONTAINER_FILE)).unwrap()
    }

    /// In place, as a disk does it.
    fn damage(&self, pages: std::ops::Range<usize>) {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(self.dir.join(CONTAINER_FILE))
            .unwrap();
        file.seek(SeekFrom::Start((pages.start * PAGE) as u64))
            .unwrap();
        file.write_all(&vec![0; pages.len() * PAGE]).unwrap();
    }
}

fn content() -> Vec<u8> {
    (0..60_000u32).map(|i| (i % 249) as u8).collect()
}

#[test]
fn repair_data_follows_the_vault_and_repairs_it() {
    let s = Setup::new();
    assert!(!s.view().on);
    assert_eq!(s.svc.protect_vault().unwrap(), Repaired::default());
    assert!(s.view().on && s.view().up_to_date && s.view().bytes > 0);

    // By itself, after a change.
    s.session()
        .container_add_from_reader("b.bin", 60_000, &mut &content()[..])
        .unwrap();
    s.wait_until_up_to_date();
    let good = s.bytes();
    s.damage(2..8);
    assert_eq!(
        s.svc.protect_vault().unwrap(),
        Repaired { pages: 6, lost: 0 }
    );
    assert!(good == s.bytes());
    assert_eq!(*guard(&s.notices.0), [(6, 0)]);

    s.svc.unprotect_vault().unwrap();
    assert!(!s.view().on && !s.dir.join(REPAIR_FILE).exists());
}

#[test]
fn what_turns_out_to_be_damaged_is_repaired_on_the_disk() {
    let s = Setup::new();
    s.svc.protect_vault().unwrap();
    let good = s.bytes();
    s.damage(2..5);
    s.damage(11..14);
    assert!(s.read() == content());
    let start = Instant::now();
    while guard(&s.notices.0).is_empty() {
        assert!(start.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(10));
    }
    // It has read some of the damaged pages. A check finds all that matter.
    s.svc.check_container().unwrap();
    s.svc.protect_vault().unwrap();
    assert!(good == s.bytes());
    assert!(s.svc.check_container().unwrap().fully_ok);
}

#[test]
fn a_check_says_that_nothing_is_lost() {
    let s = Setup::new();
    s.svc.protect_vault().unwrap();
    s.damage(2..8);
    let check = s.svc.check_container().unwrap();
    assert!(!check.fully_ok && check.repaired_pages > 0);
    assert!(check.damaged.is_empty() && check.partial.is_empty());
}

#[test]
fn a_damaged_vault_is_not_protected() {
    let s = Setup::new();
    s.damage(2..40);
    let error = s.svc.protect_vault().unwrap_err();
    assert_eq!(error.code, Problem::Damaged.code());
    assert!(!s.view().on);
}

#[test]
fn a_vault_that_lost_its_header_is_still_one() {
    let s = Setup::new();
    s.svc.protect_vault().unwrap();
    s.svc.lock();
    let header = fs::read(s.dir.join(HEADER_FILE)).unwrap();
    fs::remove_file(s.dir.join(HEADER_FILE)).unwrap();
    assert!(is_vault(&s.dir));
    s.unlock();
    assert_eq!(fs::read(s.dir.join(HEADER_FILE)).unwrap(), header);
    assert!(s.read() == content());
    // An update that the last session did not get to is done now.
    s.wait_until_up_to_date();

    s.svc.lock();
    crate::relocate::delete_vault(&s.dir).unwrap();
    assert!(!s.dir.exists());
}
