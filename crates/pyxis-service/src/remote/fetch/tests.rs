use super::*;
use std::fs::OpenOptions;
use std::sync::atomic::AtomicUsize;
use tempfile::TempDir;

const PAGE: u32 = 4096;
const PAGES: u32 = 20;

/// What the other app does when a file is opened.
#[derive(Clone, Copy, PartialEq)]
enum App {
    Works,
    /// Gives the whole file, from its start to its end. Not on Windows, where
    /// a pipe says that it can seek, and does not. Only Android has such apps.
    #[cfg(unix)]
    Pipes,
    /// What a file is like whose app has an error: it can't be read.
    Breaks,
    /// A file that is shorter than the app said.
    CutsOff,
    Refuses,
    /// After 150 ms.
    RefusesLate,
    /// Never answers.
    Hangs,
}

struct Server {
    dir: TempDir,
    app: Mutex<App>,
    /// Answers like this, but only this often.
    first: Mutex<(App, usize)>,
    opened: AtomicUsize,
}

fn content(page: PackPage) -> Vec<u8> {
    let mut bytes = vec![page.index as u8; PAGE as usize];
    bytes[..16].fill(0xff);
    bytes[16] = page.pack[0];
    bytes
}

fn page(pack: u8, index: u32) -> PackPage {
    let pack = [pack; 16];
    PackPage { pack, index }
}

impl Server {
    fn new() -> Arc<Server> {
        let dir = tempfile::tempdir().unwrap();
        for pack in 1..=6 {
            let bytes: Vec<u8> = (0..PAGES).flat_map(|n| content(page(pack, n))).collect();
            std::fs::write(dir.path().join(pack.to_string()), bytes).unwrap();
        }
        Arc::new(Server {
            dir,
            app: Mutex::new(App::Works),
            first: Mutex::new((App::Works, 0)),
            opened: AtomicUsize::new(0),
        })
    }

    fn open(&self, uri: &str) -> Result<File, AppError> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        let app = {
            let mut first = guard(&self.first);
            if first.1 > 0 {
                first.1 -= 1;
                first.0
            } else {
                *guard(&self.app)
            }
        };
        let path = self.dir.path().join(uri);
        match app {
            App::Works => Ok(File::open(path).unwrap()),
            #[cfg(unix)]
            App::Pipes => Ok(pipe(std::fs::read(path).unwrap())),
            App::Breaks => Ok(OpenOptions::new().append(true).open(path).unwrap()),
            App::CutsOff => {
                let short = self.dir.path().join(format!("{uri}-short"));
                std::fs::write(&short, [1; 100]).unwrap();
                Ok(File::open(short).unwrap())
            }
            App::Refuses => Err("no".into()),
            App::RefusesLate => {
                std::thread::sleep(Duration::from_millis(150));
                Err("no".into())
            }
            App::Hangs => loop {
                std::thread::park();
            },
        }
    }

    fn opened(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }

    fn fetcher(self: &Arc<Self>) -> Fetcher {
        self.fetcher_with(Duration::from_millis(400))
    }

    fn fetcher_with(self: &Arc<Self>, patience: Duration) -> Fetcher {
        self.fetcher_limited(Limits {
            patience,
            pause: Duration::from_millis(300),
            ..Limits::default()
        })
    }

    fn fetcher_limited(self: &Arc<Self>, limits: Limits) -> Fetcher {
        let server = self.clone();
        let cache = PageCache::open(self.dir.path().join("cache"), PAGE, 1 << 30).unwrap();
        let fetcher = Fetcher::new(Arc::new(move |uri| server.open(uri)), PAGE, cache, limits);
        fetcher.set_packs(
            (1..=6u8)
                .map(|pack| {
                    let bytes = u64::from(PAGE) * u64::from(PAGES);
                    let uri = pack.to_string().into();
                    ([pack; 16], RemotePack { uri, bytes })
                })
                .collect(),
        );
        fetcher
    }
}

#[cfg(unix)]
fn pipe(bytes: Vec<u8>) -> File {
    use std::io::Write;
    let (reader, mut writer) = io::pipe().unwrap();
    std::thread::spawn(move || {
        // Ends when nobody reads it any more.
        let _ = writer.write_all(&bytes);
    });
    File::from(std::os::fd::OwnedFd::from(reader))
}

fn read(fetcher: &Fetcher, page: PackPage) -> Result<Vec<u8>, SourceError> {
    fetcher.read(page, Ahead::NOTHING)
}

/// Without a whole page in the output if it fails.
#[track_caller]
fn check(fetcher: &Fetcher, page: PackPage) {
    let result = read(fetcher, page);
    assert!(result == Ok(content(page)), "{page:?}: {:?}", result.err());
}

#[track_caller]
fn check_unreachable(fetcher: &Fetcher, page: PackPage) {
    assert_eq!(read(fetcher, page).err(), Some(SourceError::Unreachable));
}

#[test]
fn it_reads_every_page_through_one_open_file() {
    let server = Server::new();
    let fetcher = server.fetcher();
    for n in [3, 4, 5, 0, 19, 1] {
        check(&fetcher, page(1, n));
    }
    // And again, without the server.
    *guard(&server.app) = App::Refuses;
    check(&fetcher, page(1, 19));
    assert_eq!(server.opened(), 1);
    assert_eq!(read(&fetcher, page(1, PAGES)), Err(SourceError::NotHere));
    assert_eq!(read(&fetcher, page(9, 0)), Err(SourceError::NotHere));
    assert_eq!(server.opened(), 1);
    assert_eq!(fetcher.failures(), 0);
}

#[test]
fn what_was_fetched_is_there_the_next_time() {
    let server = Server::new();
    read(&server.fetcher(), page(2, 7)).unwrap();
    *guard(&server.app) = App::Hangs;
    let fetcher = server.fetcher();
    check(&fetcher, page(2, 7));
    assert!(fetcher.cached_bytes() >= u64::from(PAGE));
    // Not right after all.
    assert!(fetcher.forget(page(2, 7)));
    check_unreachable(&fetcher, page(2, 7));
    *guard(&server.app) = App::Works;
    check(&fetcher, page(2, 7));
    fetcher.forget_all();
    assert_eq!(fetcher.cached_bytes(), 0);
    check(&fetcher, page(2, 7));
}

/// The read that gives up on a dead connection takes it down with it. Else the
/// next read would wait for the same one, and fail as well.
#[test]
fn a_read_works_again_as_soon_as_the_server_does() {
    let server = Server::new();
    let fetcher = server.fetcher_limited(Limits {
        patience: Duration::from_millis(400),
        threads: 1,
        ..Limits::default()
    });
    // The only thread is busy with this for 300 ms.
    *guard(&server.first) = (App::RefusesLate, 2);
    *guard(&server.app) = App::Hangs;
    std::thread::scope(|scope| {
        scope.spawn(|| check_unreachable(&fetcher, page(1, 0)));
        while server.opened() == 0 {
            std::thread::yield_now();
        }
        check_unreachable(&fetcher, page(2, 0));
        *guard(&server.app) = App::Works;
        check(&fetcher, page(2, 0));
    });
}

#[cfg(unix)]
#[test]
fn a_pipe_gives_also_the_pages_before() {
    let server = Server::new();
    *guard(&server.app) = App::Pipes;
    let fetcher = server.fetcher();
    check(&fetcher, page(1, 6));
    for n in 0..10 {
        check(&fetcher, page(1, n));
    }
    assert_eq!(server.opened(), 1);
    // Back to what it did not keep.
    fetcher.forget(page(1, 2));
    check(&fetcher, page(1, 2));
    assert_eq!(server.opened(), 2);
}

#[test]
fn a_connection_that_broke_is_made_again_once() {
    for app in [App::Breaks, App::CutsOff, App::Refuses] {
        let server = Server::new();
        let fetcher = server.fetcher();
        *guard(&server.first) = (app, 1);
        check(&fetcher, page(1, 3));
        *guard(&server.app) = app;
        let before = server.opened();
        check_unreachable(&fetcher, page(2, 3));
        assert_eq!(server.opened() - before, 2);
        assert_eq!(fetcher.failures(), 1);
        // The other pack is still open.
        check(&fetcher, page(1, 4));
        // It works again when the server does.
        *guard(&server.app) = App::Works;
        check(&fetcher, page(2, 3));
    }
}

#[test]
fn a_server_that_does_not_answer_is_given_up() {
    let server = Server::new();
    *guard(&server.app) = App::Hangs;
    let fetcher = server.fetcher();
    let started = Instant::now();
    check_unreachable(&fetcher, page(1, 0));
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(400), "{took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
}

/// Runs `end` while a read waits, and returns how long the read then took.
fn ends_a_read(end: impl FnOnce(&Fetcher, &Arc<AtomicBool>)) -> Duration {
    let server = Server::new();
    *guard(&server.app) = App::Hangs;
    let fetcher = server.fetcher_with(Duration::from_secs(60));
    let cancelled = Arc::new(AtomicBool::new(false));
    std::thread::scope(|scope| {
        let waits = scope.spawn(|| with_cancel(&cancelled, || read(&fetcher, page(1, 0))));
        while server.opened() == 0 {
            std::thread::yield_now();
        }
        let started = Instant::now();
        end(&fetcher, &cancelled);
        assert_eq!(waits.join().unwrap(), Err(SourceError::Unreachable));
        started.elapsed()
    })
}

#[test]
fn nobody_waits_after_the_end() {
    let soon = Duration::from_secs(5);
    assert!(ends_a_read(|fetcher, _| fetcher.close()) < soon);
    assert!(ends_a_read(|fetcher, _| fetcher.interrupt()) < soon);
    let cancel = |_: &Fetcher, cancelled: &Arc<AtomicBool>| cancelled.store(true, Ordering::SeqCst);
    assert!(ends_a_read(cancel) < soon);
    assert!(!is_cancelled());
}

#[test]
fn an_interruption_passes_and_the_end_does_not() {
    let server = Server::new();
    let fetcher = server.fetcher();
    read(&fetcher, page(1, 0)).unwrap();
    fetcher.interrupt();
    // Also what is here already: the vault is about to be locked.
    check_unreachable(&fetcher, page(1, 0));
    std::thread::sleep(Duration::from_millis(350));
    check(&fetcher, page(1, 1));
    fetcher.close();
    check_unreachable(&fetcher, page(1, 1));
}

#[test]
fn a_hanging_server_does_not_get_more_and_more_threads() {
    let server = Server::new();
    let fetcher = server.fetcher_with(Duration::from_millis(100));
    read(&fetcher, page(6, 0)).unwrap();
    *guard(&server.app) = App::Hangs;
    std::thread::scope(|scope| {
        for pack in 1..=5 {
            let fetcher = &fetcher;
            scope.spawn(move || {
                for n in 0..8 {
                    check_unreachable(fetcher, page(pack, n));
                }
            });
        }
    });
    let most = Limits::default().threads + MAX_STUCK;
    assert!(server.opened() - 1 <= most, "{}", server.opened());
    // What is here can still be read.
    check(&fetcher, page(6, 0));
}

/// The connection has died and nobody says so.
#[test]
fn it_connects_again_after_a_connection_that_hangs() {
    let server = Server::new();
    let fetcher = server.fetcher();
    *guard(&server.first) = (App::Hangs, 1);
    check_unreachable(&fetcher, page(1, 0));
    check(&fetcher, page(1, 0));
    assert_eq!(server.opened(), 2);
}

fn many_readers(app: App) {
    let server = Server::new();
    *guard(&server.app) = app;
    let fetcher = server.fetcher_with(Duration::from_secs(30));
    std::thread::scope(|scope| {
        for reader in 0..8u32 {
            let fetcher = &fetcher;
            scope.spawn(move || {
                for step in 0..60 {
                    let n = reader * 7 + step * (reader + 1);
                    let page = page((n % 6 + 1) as u8, n * 5 % PAGES);
                    check(fetcher, page);
                }
            });
        }
    });
    let state = guard(&fetcher.0.state);
    assert!(state.pages.is_empty() && state.wanted.is_empty());
    assert!(state.idle.len() <= MAX_IDLE);
}

#[test]
fn many_readers_at_once() {
    many_readers(App::Works);
}

#[cfg(unix)]
#[test]
fn many_readers_at_once_with_pipes() {
    many_readers(App::Pipes);
}

#[test]
fn files_that_are_not_read_are_closed() {
    let server = Server::new();
    let fetcher = server.fetcher();
    for pack in 1..=6 {
        read(&fetcher, page(pack, 0)).unwrap();
    }
    let idle = guard(&fetcher.0.state).idle.len();
    assert!(idle <= MAX_IDLE, "{idle}");
}
