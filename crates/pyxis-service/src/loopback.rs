//! A tiny, locked-down web server on 127.0.0.1, used to stream videos on
//! Linux (the webview) and to let desktop `ffmpeg` grab a thumbnail without
//! writing plaintext to disk.
//!
//! # Why does this exist?
//!
//! On Windows (and macOS) the `<video>` element can read our private `pyxis://`
//! protocol directly (see `video.rs`). On Linux the webview is WebKitGTK, and
//! WebKitGTK plays video through GStreamer. GStreamer's WebKit source element
//! only understands `http`, `https` and `blob` URLs, and newer WebKit versions
//! also refuse every other scheme on purpose. We tested this in the real app:
//! a `pyxis://` video never even starts ("No URI handler implemented for pyxis").
//!
//! So on Linux the app starts a very small HTTP server that listens on the
//! computer's *loopback* address (127.0.0.1, which never leaves the machine).
//! It answers exactly one kind of request, `/v/<token>/video/<id>`, with the
//! same Range-aware, chunk-by-chunk decrypting code as `pyxis://` (`video::serve`).
//!
//! # The new risk, and how each rule below limits it
//!
//! An open port is something *other programs on this computer* can talk to,
//! and also something *web pages in your normal browser* can try to reach
//! (a page can point an `<img>` or `fetch()` at `http://127.0.0.1:12345/...`).
//! The defences, in the order a request meets them:
//!
//! 1. **127.0.0.1 only** (`bind`): other computers on your network or Wi-Fi
//!    can't connect at all. Never `0.0.0.0` (all network cards) or `::`.
//! 2. **Random port, started late, stopped early**: the OS picks a free port,
//!    the server only runs while the vault is unlocked and a video has been
//!    opened, and Lock / switching vaults / quitting shuts it down. When it's
//!    not running there is simply nothing to connect to.
//! 3. **Connection limits**: at most `MAX_CONNECTIONS` at once, a read timeout,
//!    one deadline for the whole request head, an 8 KiB limit on the request head, and `Connection: close` after every
//!    answer. A misbehaving local program can't pile up threads or memory.
//! 4. **Strict parsing** with `httparse` (the well-reviewed parser that the
//!    `hyper` HTTP library uses) instead of home-made string splitting.
//!    Anything odd (bodies, unknown methods, bad syntax) is refused.
//! 5. **Host header check** (against "DNS rebinding"): a malicious web site
//!    can make its own domain name point at 127.0.0.1, so your browser would
//!    send requests to us while believing it talks to `evil.example`. Such
//!    requests carry `Host: evil.example:port`, so we only accept
//!    `127.0.0.1:<port>` and `localhost:<port>`.
//! 6. **Origin check**: if the request says which page sent it (`Origin`),
//!    it must be our own app page. Another site's `fetch()` gets 403.
//! 7. **A secret token in the path**: 256 random bits from the operating
//!    system's secure random generator, new for every unlock. Without it a
//!    request gets "404 not found", exactly like a path that doesn't exist,
//!    so nothing can even learn that a vault is open. 256 bits can't be
//!    guessed, and we compare it in **constant time** (see `token_matches`).
//!    The token is never logged or written anywhere; only the app page gets
//!    it, through the `video_source` command. Desktop thumbnails hand
//!    `ffmpeg` (whose arguments other local programs can read) a separate
//!    token that opens only that one video, expires, and is revoked when
//!    the grab ends (`thumb_url`), which also cuts what it is still loading.
//!    On Linux a connection of another user is closed without an answer
//!    (`is_of_another_user`).
//! 8. **CORS only for the app page**: `Access-Control-Allow-Origin` is sent
//!    only when `Origin` is our own page (see `cors_allow_origin`). That lets
//!    the page draw one decoded frame onto a canvas for a video thumbnail.
//!    Packaged builds allow `tauri://localhost` and `http(s)://tauri.localhost`.
//!    Debug builds also allow the Tauri CLI built-in dev server origin,
//!    `http://127.0.0.1:<port>` / `http://localhost:<port>` (it starts at
//!    1430 and takes the next free port, e.g. 1436).
//!    A different origin still gets 403 (defence 6) and never receives this
//!    header, so it still cannot read the bytes with `fetch()`. Without the
//!    header, the canvas is tainted (`toBlob` returns null) because the page
//!    (`tauri://localhost`) and `127.0.0.1` are different sites.
//! 9. **Same rules as `pyxis://`**: locked => 401, whitelisted video types only,
//!    2 MiB per answer, every chunk authenticated, `Cache-Control: no-store`,
//!    `X-Content-Type-Options: nosniff`, and nothing ever written to disk.
//!    `Cross-Origin-Resource-Policy` is `cross-origin`: `same-origin` and
//!    `same-site` were tried in the real window and block our own page
//!    (tauri://localhost is a different site than 127.0.0.1).
//!
//! Honest limits: a program running as *your user* can read the app's memory
//! anyway (and so the token), so this doesn't protect against malware you
//! already have. Bytes on the loopback interface are not encrypted, but only
//! an administrator (root) can sniff loopback traffic.

use crate::Session;
use crate::media::Reply;
use crate::video::{self, MAX_RESPONSE_BYTES};
use pyxis_core::store;
use pyxis_core::vault::EntryId;
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// At most this many connections are handled at the same time. A video
/// player uses one or two; more are refused with "503 busy".
pub const MAX_CONNECTIONS: usize = 6;
/// The request line plus headers may not be longer than this. Real requests
/// from the webview are a few hundred bytes.
pub const MAX_HEAD_BYTES: usize = 8 * 1024;
/// At most this many header lines are accepted.
const MAX_HEADERS: usize = 32;

/// Timeouts, in a struct so the tests can make them short.
#[derive(Clone, Copy)]
pub struct Limits {
    /// How long we wait for a client to send its request. Stops "slowloris"
    /// clients that open a connection and then send nothing.
    pub read_timeout: Duration,
    /// The most a client gets for its WHOLE request head, however slowly it
    /// trickles in (`read_timeout` alone restarts with every byte).
    pub head_deadline: Duration,
    /// How long we wait for the player to take more of our answer.
    ///
    /// A video answer is streamed, and a PAUSED player simply stops reading
    /// (the socket's buffers fill up and our write waits). So this must be
    /// generous, or every pause longer than it would break the connection.
    /// A connection waiting here costs one sleeping thread and at most one
    /// 2 MiB piece of memory, is capped by `MAX_CONNECTIONS`, and is cut
    /// immediately on Lock (see `LoopbackServer::shutdown`).
    pub write_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            read_timeout: Duration::from_secs(5),
            head_deadline: Duration::from_secs(10),
            write_timeout: Duration::from_secs(30 * 60),
        }
    }
}

/// What every connection thread needs to know.
struct Shared {
    /// A *weak* link to the session: it doesn't keep the session (and the
    /// master key) alive. After Lock, `upgrade()` returns `None` and every
    /// request is refused, even one that was already in progress.
    session: Weak<Session>,
    /// 64 hex characters (256 bits). Wiped from memory when dropped.
    token: Zeroizing<String>,
    port: u16,
    limits: Limits,
    active: AtomicUsize,
    stopping: AtomicBool,
    /// A second handle to every open connection, so `shutdown` can cut them
    /// all at once (a write that is waiting for a paused player would
    /// otherwise only notice Lock when it times out).
    open: Mutex<HashMap<u64, TcpStream>>,
    next_conn: AtomicU64,
    /// Short-lived tokens for ONE video each (desktop thumbnails: the URL
    /// goes on `ffmpeg`'s command line, which other local programs can
    /// read), indexed by `EntryId`. Removed when dropped or expired.
    grants: Mutex<HashMap<EntryId, Vec<Grant>>>,
    /// Bounded worker pool queue so sequential HTTP Range requests reuse
    /// worker threads instead of spawning a new OS thread per chunk.
    pool: (Mutex<PoolState>, Condvar),
    workers: Mutex<Vec<JoinHandle<()>>>,
}

#[derive(Default)]
struct PoolState {
    queue: VecDeque<(TcpStream, Slot)>,
    idle: usize,
    spawned: usize,
    stopping: bool,
}

/// A token that opens only its bucket's `EntryId`, and only until `until`.
struct Grant {
    #[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
    key: u64,
    token: Zeroizing<String>,
    until: Instant,
}

/// A URL for one video, valid until dropped (or until it expires). Its
/// token can't open any other video and is useless after the grab.
#[cfg(any(not(any(target_os = "android", target_os = "ios")), test))]
pub struct ThumbUrl {
    url: Zeroizing<String>,
    shared: Arc<Shared>,
    entry_id: EntryId,
    key: u64,
}

#[cfg(any(not(any(target_os = "android", target_os = "ios")), test))]
impl ThumbUrl {
    pub fn as_str(&self) -> &str {
        &self.url
    }
}

#[cfg(any(not(any(target_os = "android", target_os = "ios")), test))]
impl Drop for ThumbUrl {
    fn drop(&mut self) {
        let mut grants = crate::guard(&self.shared.grants);
        if let Some(list) = grants.get_mut(&self.entry_id) {
            list.retain(|g| g.key != self.key);
            if list.is_empty() {
                grants.remove(&self.entry_id);
            }
        }
    }
}

/// A running server. Dropping it (or calling `stop`) shuts it down.
pub struct LoopbackServer {
    shared: Arc<Shared>,
    accept_thread: Option<JoinHandle<()>>,
}

/// A fresh 256-bit token as 64 hex characters, from the OS's secure random
/// number generator (`getrandom`: the same source the crypto crates use).
fn new_token() -> io::Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(Zeroizing::new(store::to_hex(&*bytes)))
}

/// Compares the token from a URL with ours in **constant time**.
///
/// PITFALL: a normal `==` stops at the first different character. An
/// attacker who can measure tiny time differences could then guess the token
/// one character at a time ("timing attack"). `ct_eq` from the `subtle`
/// crate always looks at every byte, so the time doesn't depend on how much
/// of a guess was right. (A different *length* is answered quickly, but the
/// length is no secret: it's always 64.)
fn token_matches(ours: &str, candidate: &str) -> bool {
    bool::from(ours.as_bytes().ct_eq(candidate.as_bytes()))
}

/// The session token opens every video; a thumbnail grant opens only its
/// own video, and only until it expires or is revoked.
fn token_allows(shared: &Shared, token: &str, id: &EntryId) -> Option<Access> {
    if token_matches(&shared.token, token) {
        return Some(Access::Session);
    }
    let now = Instant::now();
    (crate::guard(&shared.grants).get(id)?.iter())
        .find(|g| g.until > now && token_matches(&g.token, token))
        .map(|g| Access::Grant(g.key))
}

/// What a request was let in with.
#[derive(Clone, Copy)]
enum Access {
    Session,
    /// The key of a [`Grant`].
    Grant(u64),
}

impl Access {
    /// Whether an answer that is on its way may go on.
    fn is_still_good(self, shared: &Shared, id: &EntryId) -> bool {
        let Access::Grant(key) = self else {
            return true;
        };
        let now = Instant::now();
        (crate::guard(&shared.grants).get(id))
            .is_some_and(|list| list.iter().any(|g| g.key == key && g.until > now))
    }
}

impl LoopbackServer {
    /// Starts listening on 127.0.0.1 with a port chosen by the OS.
    pub fn start(session: Weak<Session>, limits: Limits) -> io::Result<Self> {
        if crate::platform::detect_pyxis_os() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Loopback media server is disabled on pyxisOS (LAW-05.4).",
            ));
        }
        // Port 0 = "any free port". 127.0.0.1 = this computer only.
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        let port = listener.local_addr()?.port();
        let shared = Arc::new(Shared {
            session,
            token: new_token()?,
            port,
            limits,
            active: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
            open: Mutex::new(HashMap::new()),
            next_conn: AtomicU64::new(0),
            grants: Mutex::new(HashMap::new()),
            pool: (Mutex::new(PoolState::default()), Condvar::new()),
            workers: Mutex::new(Vec::new()),
        });
        let accept_shared = shared.clone();
        let accept_thread = thread::Builder::new()
            .name("pyxis-video-server".into())
            .spawn(move || accept_loop(listener, accept_shared))?;
        Ok(LoopbackServer {
            shared,
            accept_thread: Some(accept_thread),
        })
    }

    #[cfg(test)]
    pub fn port(&self) -> u16 {
        self.shared.port
    }

    /// The URL prefix the page puts in front of `video/<id>`. Contains the
    /// secret token, so it is only ever returned to our own page.
    pub fn base_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/v/{}/",
            self.shared.port,
            self.shared.token.as_str()
        )
    }

    /// A URL for `id` only, with its own token that stops working when the
    /// returned value is dropped or after `valid_for`. For `ffmpeg`, whose
    /// arguments other local programs can see; the page keeps `base_url`.
    #[cfg(any(not(any(target_os = "android", target_os = "ios")), test))]
    pub fn thumb_url(&self, id: &EntryId, valid_for: Duration) -> io::Result<ThumbUrl> {
        let token = new_token()?;
        let url = Zeroizing::new(format!(
            "http://127.0.0.1:{}/v/{}/video/{}",
            self.shared.port,
            token.as_str(),
            store::to_hex(id)
        ));
        let key = self.shared.next_conn.fetch_add(1, Ordering::SeqCst);
        let mut grants = crate::guard(&self.shared.grants);
        let now = Instant::now();
        grants.retain(|_, list| {
            list.retain(|g| g.until > now);
            !list.is_empty()
        });
        grants.entry(*id).or_default().push(Grant {
            key,
            token,
            until: now + valid_for,
        });
        Ok(ThumbUrl {
            url,
            shared: self.shared.clone(),
            entry_id: *id,
            key,
        })
    }

    /// Is this server serving `session`? (Used to restart it for a new vault.)
    pub fn serves(&self, session: &Arc<Session>) -> bool {
        Weak::ptr_eq(&self.shared.session, &Arc::downgrade(session))
    }

    /// Stops accepting connections, closes the port, and cuts every open
    /// connection (a video that is playing stops getting data at once).
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        let Some(thread) = self.accept_thread.take() else {
            return;
        };
        self.shared.stopping.store(true, Ordering::SeqCst);
        // Cut every open connection: blocked reads and writes return an
        // error straight away and their threads end.
        for conn in crate::guard(&self.shared.open).values() {
            let _ = conn.shutdown(Shutdown::Both);
        }
        // `accept()` blocks until someone connects, so we connect once
        // ourselves to wake it up; it then sees `stopping` and returns, and
        // the listening socket is closed when the thread ends.
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.shared.port));
        let _ = thread.join();
        let (lock, cv) = &self.shared.pool;
        {
            let mut state = lock.lock().unwrap_or_else(|p| p.into_inner());
            state.stopping = true;
            state.queue.clear();
            cv.notify_all();
        }
        let workers = std::mem::take(&mut *crate::guard(&self.shared.workers));
        for w in workers {
            let _ = w.join();
        }
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Frees a connection's place (counter and `open` entry) when its thread
/// ends, even if it ends early or panics.
struct Slot(Arc<Shared>, u64);

impl Drop for Slot {
    fn drop(&mut self) {
        crate::guard(&self.0.open).remove(&self.1);
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Closes a turned-away connection so the client still gets our "503" or "431".
/// Closing with the client's request still unread makes Windows send a
/// reset, which throws away the reply we already wrote. So: say we're done
/// writing, then briefly read and discard what the client sent.
fn refuse_gently(mut stream: TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let mut sink = [0u8; 1024];
    for _ in 0..8 {
        match stream.read(&mut sink) {
            Ok(n) if n > 0 => {}
            _ => break,
        }
    }
}

/// Whether the other end of `stream` belongs to a program of another user, who
/// may have seen the link in the arguments of `ffmpeg`. The kernel's list of
/// connections has the owner of each. Where it can't be read, only the token
/// protects the video, as on other systems.
#[cfg(target_os = "linux")]
fn is_of_another_user(stream: &TcpStream, port: u16) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(SocketAddr::V4(client)) = stream.peer_addr() else {
        return true;
    };
    let Ok(us) = std::fs::metadata("/proc/self").map(|m| m.uid()) else {
        return false;
    };
    // A connection can be missing when others come and go meanwhile.
    for _ in 0..3 {
        let Ok(list) = std::fs::read_to_string("/proc/net/tcp") else {
            return false;
        };
        if let Some(owner) = owner_of(&list, client, port) {
            return owner != us;
        }
    }
    true
}

#[cfg(not(target_os = "linux"))]
fn is_of_another_user(_: &TcpStream, _: u16) -> bool {
    false
}

/// The user id in the line of `/proc/net/tcp` for a connection from `client`
/// to our `port`.
#[cfg(target_os = "linux")]
fn owner_of(list: &str, client: std::net::SocketAddrV4, port: u16) -> Option<u32> {
    let address = |ip: Ipv4Addr, port: u16| {
        let ip = u32::from_ne_bytes(ip.octets());
        format!("{ip:08X}:{port:04X}")
    };
    let from = address(*client.ip(), client.port());
    let to = address(Ipv4Addr::LOCALHOST, port);
    list.lines().skip(1).find_map(|line| {
        let mut fields = line.split_whitespace().skip(1);
        if fields.next()? != from || fields.next()? != to {
            return None;
        }
        fields.nth(4)?.parse().ok()
    })
}

fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    for stream in listener.incoming() {
        if shared.stopping.load(Ordering::SeqCst) {
            break; // `listener` is dropped here: the port is closed
        }
        let Ok(mut stream) = stream else {
            continue;
        };
        // Belt and braces: we only listen on 127.0.0.1, so this can't fail,
        // but a connection from anywhere else must never be answered.
        if !matches!(stream.peer_addr(), Ok(addr) if addr.ip().is_loopback()) {
            continue;
        }
        if is_of_another_user(&stream, shared.port) {
            continue;
        }
        if shared.active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            shared.active.fetch_sub(1, Ordering::SeqCst);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
            let _ = write_reply(&mut stream, Reply::error(503, "busy"), false);
            refuse_gently(stream);
            continue;
        }
        let conn_id = shared.next_conn.fetch_add(1, Ordering::SeqCst);
        if let Ok(copy) = stream.try_clone() {
            crate::guard(&shared.open).insert(conn_id, copy);
        }
        let slot = Slot(shared.clone(), conn_id);
        // Lock may have happened between `accept` and here: don't start.
        if shared.stopping.load(Ordering::SeqCst) {
            continue;
        }
        let (lock, cv) = &shared.pool;
        let mut state = lock.lock().unwrap_or_else(|p| p.into_inner());
        if state.stopping {
            continue;
        }
        state.queue.push_back((stream, slot));
        if needs_worker(state.queue.len(), state.idle, state.spawned) {
            state.spawned += 1;
            let worker_shared = shared.clone();
            if let Ok(handle) = thread::Builder::new()
                .name("pyxis-video-worker".into())
                .spawn(move || worker_loop(worker_shared))
            {
                crate::guard(&shared.workers).push(handle);
            } else {
                state.spawned = state.spawned.saturating_sub(1);
                // No worker exists yet if this was the first spawn attempt.
                if state.spawned == 0 {
                    let _ = state.queue.pop_back();
                }
            }
        }
        cv.notify_one();
    }
}

/// Whether a queued connection would be left without a worker. Every
/// queued connection needs its own worker: an idle one that was already
/// woken for an earlier connection (but hasn't taken it yet) still counts
/// in `idle`, so compare against the queue length, not just `idle == 0`.
/// Otherwise a second request can sit in the queue behind a long video
/// stream until some later connection happens to start a worker.
fn needs_worker(queued: usize, idle: usize, spawned: usize) -> bool {
    queued > idle && spawned < MAX_CONNECTIONS
}

fn worker_loop(shared: Arc<Shared>) {
    let (lock, cv) = &shared.pool;
    let mut state = lock.lock().unwrap_or_else(|p| p.into_inner());
    loop {
        if let Some((stream, slot)) = state.queue.pop_front() {
            drop(state);
            let _slot = slot;
            handle_connection(stream, &shared);
            state = lock.lock().unwrap_or_else(|p| p.into_inner());
        } else if state.stopping {
            break;
        } else {
            state.idle += 1;
            state = cv.wait(state).unwrap_or_else(|p| p.into_inner());
            state.idle = state.idle.saturating_sub(1);
        }
    }
}

/// Reads one request, answers it, closes the connection.
fn handle_connection(mut stream: TcpStream, shared: &Shared) {
    let _ = stream.set_read_timeout(Some(shared.limits.read_timeout));
    let _ = stream.set_write_timeout(Some(shared.limits.write_timeout));
    let _ = stream.set_nodelay(true);

    let head = match read_head(&mut stream, &shared.limits) {
        Ok(head) => head,
        Err(HeadError::TooLarge) => {
            let _ = write_reply(&mut stream, Reply::error(431, "request too large"), false);
            refuse_gently(stream);
            return;
        }
        // Timeout or the client went away: nothing worth answering.
        Err(HeadError::Io) => return,
    };
    match answer(&head, shared) {
        Answer::Reply(reply, is_head) => {
            let _ = write_reply(&mut stream, reply, is_head);
        }
        Answer::Video {
            id,
            access,
            plan,
            is_head,
        } => {
            let may_go_on = || access.is_still_good(shared, &id);
            let _ = stream_video(&mut stream, shared, &id, plan, is_head, &may_go_on);
        }
    }
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

/// Sends a video answer: the head, then the bytes in authenticated pieces of
/// at most `MAX_RESPONSE_BYTES`, written straight into the socket.
///
/// Why pieces and not one big body: a 10-minute video is ~180 MB, and the
/// player reads it slowly (as it plays). Each piece is decrypted only when
/// the previous one has been taken by the player, so memory stays at about
/// one piece per connection, whatever the file size.
///
/// Before EVERY piece we check that the vault is still unlocked (the weak
/// session link can still be upgraded, `closed` is not set, the server isn't
/// stopping), and that the link for a thumbnail was not taken back. After Lock the connection is closed mid-answer, and the player
/// sees an error instead of more video.
///
/// Integrity: each piece is fully checked before it is written. If a later
/// chunk turns out to be tampered with, we stop and close the connection;
/// the player sees a cut-off answer (an error), never forged bytes. What it
/// already got had passed its own checks.
/// Slice timeout used during video streaming writes so `stop()` / Lock cuts a
/// paused player within ~100 ms even on Windows Winsock, where `shutdown()` on
/// a cloned socket does not reliably wake a thread blocked in a long `send()`.
const WRITE_POLL_SLICE: Duration = Duration::from_millis(100);

fn write_all_interruptible(
    stream: &mut TcpStream,
    mut buf: &[u8],
    shared: &Shared,
    timeout: Duration,
    may_go_on: &dyn Fn() -> bool,
) -> io::Result<()> {
    let mut deadline = Instant::now() + timeout;
    while !buf.is_empty() {
        if shared.stopping.load(Ordering::SeqCst) || shared.session.upgrade().is_none() {
            return Err(io::Error::other("locked"));
        }
        if !may_go_on() {
            return Err(io::Error::other("the link was taken back"));
        }
        match stream.write(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "connection closed",
                ));
            }
            Ok(n) => {
                buf = &buf[n..];
                deadline = Instant::now() + timeout;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "write timed out"));
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn stream_video(
    stream: &mut TcpStream,
    shared: &Shared,
    id: &EntryId,
    plan: video::Plan,
    is_head: bool,
    may_go_on: &dyn Fn() -> bool,
) -> io::Result<()> {
    let (status, headers) = plan.headers();
    write_head(stream, status, plan.mime, plan.len, &headers)?;
    if is_head {
        return Ok(());
    }
    let slice = shared.limits.write_timeout.min(WRITE_POLL_SLICE);
    let _ = stream.set_write_timeout(Some(slice));
    let mut pos = plan.start;
    let mut left = plan.len;
    while left > 0 {
        let piece = {
            // Hold the session only while decrypting this piece, never while
            // waiting for the player.
            let Some(session) = shared.session.upgrade() else {
                return Err(io::Error::other("locked"));
            };
            if shared.stopping.load(Ordering::SeqCst) || !may_go_on() {
                return Err(io::Error::other("locked"));
            }
            video::read_source(&session, id, pos, left.min(MAX_RESPONSE_BYTES))
                .map_err(|_| io::Error::other("piece failed"))?
        };
        let timeout = shared.limits.write_timeout;
        write_all_interruptible(stream, &piece, shared, timeout, may_go_on)?;
        pos += piece.len() as u64;
        left -= piece.len() as u64;
    }
    Ok(())
}

enum HeadError {
    TooLarge,
    Io,
}

/// Reads bytes until the blank line that ends the request head
/// (`\r\n\r\n`), but never more than `MAX_HEAD_BYTES`.
fn read_head(stream: &mut TcpStream, limits: &Limits) -> Result<Vec<u8>, HeadError> {
    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 1024];
    let deadline = Instant::now() + limits.head_deadline;
    loop {
        // One deadline for the whole head: a client sending a byte every
        // few seconds can't hold a connection slot for long.
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(HeadError::Io);
        }
        let _ = stream.set_read_timeout(Some(left.min(limits.read_timeout)));
        let n = stream.read(&mut buf).map_err(|_| HeadError::Io)?;
        if n == 0 {
            return Err(HeadError::Io); // closed before finishing the head
        }
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(head);
        }
        if head.len() >= MAX_HEAD_BYTES {
            return Err(HeadError::TooLarge);
        }
    }
}

/// What `answer` decided.
enum Answer {
    /// A complete reply (errors, mostly), and whether the request was HEAD.
    Reply(Reply, bool),
    /// A video to stream: everything is checked and the entry is open.
    Video {
        id: EntryId,
        access: Access,
        plan: video::Plan,
        is_head: bool,
    },
}

/// Decides the answer for one request head. No socket code here, so the
/// rules are easy to read in one place.
fn answer(raw: &[u8], shared: &Shared) -> Answer {
    match check_request(raw, shared) {
        Ok((checked, is_head)) => checked.into_answer(is_head),
        Err((reply, is_head)) => Answer::Reply(reply, is_head),
    }
}

/// A request that passed every check: the video id and its Range header.
struct Checked<'a> {
    id: EntryId,
    access: Access,
    range: Option<&'a str>,
    shared: &'a Shared,
}

impl Checked<'_> {
    fn into_answer(self, is_head: bool) -> Answer {
        // Defence 9: the very same rules as video::plan. A locked vault
        // (session gone, or closing) gets 401.
        let session = self.shared.session.upgrade();
        if self.shared.stopping.load(Ordering::SeqCst) {
            return Answer::Reply(Reply::error(401, "the vault is locked"), is_head);
        }
        match video::plan(session.as_deref(), &self.id, self.range, None) {
            Ok(plan) => Answer::Video {
                id: self.id,
                access: self.access,
                plan,
                is_head,
            },
            Err(reply) => Answer::Reply(reply, is_head),
        }
    }
}

/// Checks everything about a request except the vault itself. Returns the
/// error reply (and "was it HEAD") when something is wrong.
fn check_request<'a>(
    raw: &'a [u8],
    shared: &'a Shared,
) -> Result<(Checked<'a>, bool), (Reply, bool)> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(raw) {
        Ok(httparse::Status::Complete(_)) => {}
        // Too many headers, bad syntax, or (can't happen after read_head) incomplete.
        _ => return Err((Reply::error(400, "bad request"), false)),
    }

    // Methods: GET and HEAD only (used by desktop ffmpeg/ffprobe and fallback libmpv).
    let is_head = match req.method {
        Some("GET") => false,
        Some("HEAD") => true,
        _ => {
            let reply =
                Reply::error(405, "method not allowed").with_header("Allow", "GET, HEAD".into());
            return Err((reply, false));
        }
    };

    // Look up a header by name; a header given twice counts as malformed.
    let header = |name: &str| -> Result<Option<&str>, ()> {
        let mut found = req
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name));
        let first = found.next();
        if found.next().is_some() {
            return Err(());
        }
        match first {
            None => Ok(None),
            Some(h) => std::str::from_utf8(h.value).map(Some).map_err(|_| ()),
        }
    };
    let (Ok(host), Ok(origin), Ok(range)) = (header("host"), header("origin"), header("range"))
    else {
        return Err((Reply::error(400, "bad request"), is_head));
    };
    // A GET has no body. Refusing these headers avoids any confusion about
    // where one request ends ("request smuggling" tricks).
    if !matches!(header("content-length"), Ok(None) | Ok(Some("0")))
        || !matches!(header("transfer-encoding"), Ok(None))
    {
        return Err((Reply::error(400, "bad request"), is_head));
    }

    // Defence 5: DNS rebinding. Only our exact address is accepted.
    let port = shared.port;
    let host_ok = matches!(host, Some(h) if h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}"));
    if !host_ok {
        return Err((Reply::error(421, "misdirected request"), is_head));
    }
    // Defence 6: neither ffmpeg nor libmpv sends an Origin header; reject any
    // browser-originated request unconditionally.
    if origin.is_some() {
        return Err((Reply::error(403, "forbidden"), is_head));
    }

    // Defence 7: /v/<token>/video/<id>, nothing else. Wrong or missing token
    // looks exactly like an unknown path (404), so it reveals nothing.
    let path = req.path.unwrap_or("");
    let path = path.split_once('?').map_or(path, |(p, _)| p);
    let mut parts = path.split('/');
    let (Some(""), Some("v"), Some(token), Some("video"), Some(id_text), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err((Reply::error(404, "not found"), is_head));
    };
    let Some(id) = store::from_hex(id_text) else {
        return Err((Reply::error(404, "not found"), is_head));
    };
    let Some(access) = token_allows(shared, token, &id) else {
        return Err((Reply::error(404, "not found"), is_head));
    };

    let checked = Checked {
        id,
        access,
        range,
        shared,
    };
    Ok((checked, is_head))
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        206 => "Partial Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

/// Writes a complete reply: head and (unless HEAD) the body.
fn write_reply(stream: &mut TcpStream, reply: Reply, is_head: bool) -> io::Result<()> {
    let len = reply.body.len() as u64;
    write_head(
        stream,
        reply.status,
        reply.content_type,
        len,
        &reply.headers,
    )?;
    if !is_head {
        stream.write_all(&reply.body)?;
    }
    Ok(())
}

/// Writes the status line and headers.
fn write_head(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    len: u64,
    headers: &[(&'static str, String)],
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {len}\r\n",
        reason(status),
    );
    // Same safety headers as pyxis:// (see lib.rs `to_http`), plus:
    // * Connection: close  - one request per connection, no idle keep-alive;
    // * Referrer-Policy    - never pass our URL (with its token) on;
    // * Access-Control-Allow-Origin only when the request named our page
    //   (added via reply headers / stream_video). Other origins get none.
    // * Cross-Origin-Resource-Policy: cross-origin - tested in the REAL
    //   window (WebKitGTK 2.54, Oct 2026): with `same-origin` or `same-site`
    //   the <video> refuses every response, because our page
    //   (tauri://localhost) is a different site than 127.0.0.1. So the
    //   strictest value that works is `cross-origin` (the same as sending
    //   nothing); we send it explicitly so the choice is visible. What
    //   really keeps other pages out is the secret token, the Host check
    //   and the Origin check above - see ROADMAP.md.
    head.push_str(
        "Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cross-Origin-Resource-Policy: cross-origin\r\n\
         Connection: close\r\n",
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyxis_core::vault::Algorithm;
    use std::io::Cursor;
    use std::path::Path;

    fn session(dir: &Path) -> Arc<Session> {
        session_with(dir, Algorithm::DEFAULT)
    }

    /// A small session (128 KiB container) for fast HTTP protocol tests.
    fn session_with(dir: &Path, alg: Algorithm) -> Arc<Session> {
        let (_header, key, lock, container) =
            pyxis_core::container::Container::create_for_tests(dir, b"testpass1", alg, 4096, 32)
                .unwrap();
        Arc::new(Session::new(dir.to_path_buf(), key, lock, container))
    }

    /// A larger session (8 MiB container) for multi-MiB piece streaming tests.
    fn big_session_with(dir: &Path, alg: Algorithm) -> Arc<Session> {
        let (_header, key, lock, container) =
            pyxis_core::container::Container::create_for_tests(dir, b"testpass1", alg, 4096, 2048)
                .unwrap();
        Arc::new(Session::new(dir.to_path_buf(), key, lock, container))
    }

    fn add(session: &Session, name: &str, data: &[u8]) -> String {
        let id = session
            .container_add_from_reader(name, data.len() as u64, &mut Cursor::new(data.to_vec()))
            .unwrap();
        store::to_hex(&id)
    }

    fn quick() -> Limits {
        Limits {
            read_timeout: Duration::from_millis(200),
            head_deadline: Duration::from_millis(600),
            write_timeout: Duration::from_secs(2),
        }
    }

    /// Sends raw bytes, returns (status, headers text, body).
    fn raw(port: u16, request: &[u8]) -> (u16, String, Vec<u8>) {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(request).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        let split = out
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("no head");
        let head = String::from_utf8_lossy(&out[..split]).to_string();
        let status = head[9..12].parse().unwrap();
        (status, head, out[split + 4..].to_vec())
    }

    fn get(server: &LoopbackServer, path: &str, extra: &str) -> (u16, String, Vec<u8>) {
        let port = server.port();
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{extra}\r\n");
        raw(port, req.as_bytes())
    }

    fn video_path(server: &LoopbackServer, id: &str) -> String {
        let base = server.base_url();
        let path = base.split_once(&format!(":{}", server.port())).unwrap().1;
        format!("{path}video/{id}")
    }

    #[test]
    fn listens_on_loopback_only_with_a_fresh_token() {
        let tmp = tempfile::tempdir().unwrap();
        let s = session(tmp.path());
        let a = LoopbackServer::start(Arc::downgrade(&s), quick()).unwrap();
        let b = LoopbackServer::start(Arc::downgrade(&s), quick()).unwrap();
        assert!(a.base_url().starts_with("http://127.0.0.1:"));
        let token = |srv: &LoopbackServer| srv.base_url().split('/').nth(4).unwrap().to_owned();
        assert_eq!(token(&a).len(), 64);
        assert_ne!(token(&a), token(&b));
        assert!(token_matches(&token(&a), &token(&a)));
        assert!(!token_matches(&token(&a), &token(&b)));
        assert!(!token_matches(&token(&a), ""));
    }

    #[test]
    fn serves_ranges_correctly_over_http() {
        // Same checks for both vault algorithms (the reader dispatches on it).
        for alg in Algorithm::ALL {
            let tmp = tempfile::tempdir().unwrap();
            let s = session_with(tmp.path(), alg);
            let data: Vec<u8> = (0..300u32).map(|i| (i * 7 % 251) as u8).collect();
            let id = add(&s, "clip.webm", &data);
            let server = LoopbackServer::start(Arc::downgrade(&s), quick()).unwrap();
            let path = video_path(&server, &id);

            let (status, head, body) = get(&server, &path, "Range: bytes=5-200\r\n");
            assert_eq!(status, 206);
            assert_eq!(body, &data[5..=200]);
            assert!(head.contains("Content-Range: bytes 5-200/300"), "{head}");
            assert!(head.contains("Content-Type: video/webm"));
            assert!(head.contains("Cache-Control: no-store"));
            assert!(head.contains("X-Content-Type-Options: nosniff"));
            assert!(head.contains("Cross-Origin-Resource-Policy: cross-origin"));
            assert!(head.contains("Connection: close"));
            assert!(
                !head.to_lowercase().contains("access-control"),
                "no CORS: {head}"
            );

            let (status, _, body) = get(&server, &path, "");
            assert_eq!((status, body), (200, data.clone()));

            // HEAD: same headers, no body.
            let port = server.port();
            let req = format!("HEAD {path} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
            let (status, head, body) = raw(port, req.as_bytes());
            assert_eq!(status, 200);
            assert!(head.contains("Content-Length: 300") && body.is_empty());
        }
    }

    #[test]
    fn token_host_origin_and_path_are_checked() {
        let tmp = tempfile::tempdir().unwrap();
        let s = session(tmp.path());
        let id = add(&s, "clip.mp4", b"\x00123456789");
        let spoof_avi = add(&s, "fake.avi", b"not-a-riff-header");
        let txt_id = add(&s, "note.txt", b"plain text");
        let server = LoopbackServer::start(Arc::downgrade(&s), quick()).unwrap();
        let good = video_path(&server, &id);
        let port = server.port();

        // Missing or wrong token: 404, like any unknown path.
        assert_eq!(get(&server, &format!("/video/{id}"), "").0, 404);
        assert_eq!(get(&server, &format!("/v/video/{id}"), "").0, 404);
        let wrong = format!("/v/{}/video/{id}", "0".repeat(64));
        assert_eq!(get(&server, &wrong, "").0, 404);
        assert_eq!(get(&server, &format!("{good}/extra"), "").0, 404);
        assert_eq!(
            get(&server, &good.replace(&id, "../../etc/passwd"), "").0,
            404
        );

        // Non-video and spoofed .avi are refused with 415.
        assert_eq!(get(&server, &video_path(&server, &spoof_avi), "").0, 415);
        assert_eq!(get(&server, &video_path(&server, &txt_id), "").0, 415);

        // DNS rebinding: wrong, missing or doubled Host.
        let rebind = format!("GET {good} HTTP/1.1\r\nHost: evil.example:{port}\r\n\r\n");
        assert_eq!(raw(port, rebind.as_bytes()).0, 421);
        let no_host = format!("GET {good} HTTP/1.1\r\n\r\n");
        assert_eq!(raw(port, no_host.as_bytes()).0, 421);
        let other_port = format!("GET {good} HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n");
        assert_eq!(raw(port, other_port.as_bytes()).0, 421);
        let twice = format!("GET {good} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: x\r\n\r\n");
        assert_eq!(raw(port, twice.as_bytes()).0, 400);

        // Any Origin header (external site, localhost web server, or legacy Tauri origin) is 403.
        for origin in [
            "https://evil.example",
            "http://127.0.0.1:1430",
            "tauri://localhost",
        ] {
            let (status, head, _) = get(&server, &good, &format!("Origin: {origin}\r\n"));
            assert_eq!(status, 403, "{origin}");
            assert!(!head.to_lowercase().contains("access-control"), "{head}");
        }
        // OPTIONS is refused (only GET and HEAD are allowed).
        let opt = format!("OPTIONS {good} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        assert_eq!(raw(port, opt.as_bytes()).0, 405);
    }

    #[test]
    fn malformed_and_oversized_requests_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let s = session(tmp.path());
        let server = LoopbackServer::start(Arc::downgrade(&s), quick()).unwrap();
        let port = server.port();
        assert_eq!(raw(port, b"HELLO\r\n\r\n").0, 400);
        assert_eq!(raw(port, b"GET / HTTP/1.1\r\nBad Header\r\n\r\n").0, 400);
        let post = format!("POST /x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        assert_eq!(raw(port, post.as_bytes()).0, 405);
        let body =
            format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\n\r\nhello");
        assert_eq!(raw(port, body.as_bytes()).0, 400);
        // Transfer-Encoding smuggling and duplicate Origin/Range headers -> 400.
        let te = format!(
            "GET /x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        assert_eq!(raw(port, te.as_bytes()).0, 400);
        let dup_origin =
            format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: a\r\nOrigin: b\r\n\r\n");
        assert_eq!(raw(port, dup_origin.as_bytes()).0, 400);
        let dup_range = format!(
            "GET /x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nRange: bytes=0-1\r\nRange: bytes=2-3\r\n\r\n"
        );
        assert_eq!(raw(port, dup_range.as_bytes()).0, 400);
        let huge = format!(
            "GET /x HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
            "a".repeat(MAX_HEAD_BYTES)
        );
        assert_eq!(raw(port, huge.as_bytes()).0, 431);
        let many: String = (0..MAX_HEADERS + 5)
            .map(|i| format!("X-{i}: y\r\n"))
            .collect();
        let req = format!("GET /x HTTP/1.1\r\n{many}\r\n");
        assert_eq!(raw(port, req.as_bytes()).0, 400);
    }

    /// Closing with input still unread resets the connection, and a reset
    /// makes Windows throw away the reply. Linux keeps the reply but reports
    /// the reset, so this fails there too if the rest isn't read first.
    #[test]
    fn an_oversized_request_gets_its_reply_without_a_reset() {
        let tmp = tempfile::tempdir().unwrap();
        let s = session(tmp.path());
        let server = LoopbackServer::start(Arc::downgrade(&s), quick()).unwrap();
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, server.port())).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let huge = format!(
            "GET /x HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
            "a".repeat(MAX_HEAD_BYTES + 4096)
        );
        client.write_all(huge.as_bytes()).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 431 "));
    }

    #[test]
    fn connection_cap_and_slow_clients() {
        let tmp = tempfile::tempdir().unwrap();
        let s = session(tmp.path());
        let server = LoopbackServer::start(Arc::downgrade(&s), quick()).unwrap();
        let port = server.port();
        // Open the maximum number of connections and send nothing (a "slow
        // loris" client): they occupy every slot...
        let idle: Vec<TcpStream> = (0..MAX_CONNECTIONS)
            .map(|_| TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap())
            .collect();
        thread::sleep(Duration::from_millis(50));
        // ...so the next one is turned away straight away.
        let (status, _, _) = raw(port, b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(status, 503);
        // After the read timeout the idle ones are dropped and slots free up.
        thread::sleep(quick().read_timeout + Duration::from_millis(120));
        let probe = format!("GET /nope HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        assert_eq!(raw(port, probe.as_bytes()).0, 404);
        drop(idle);
    }

    #[test]
    fn taking_a_thumbnail_link_back_cuts_what_is_still_loading() {
        let tmp = tempfile::tempdir().unwrap();
        let s = big_session_with(tmp.path(), Algorithm::DEFAULT);
        let size = 3 * MAX_RESPONSE_BYTES as usize;
        let id = add(&s, "big.webm", &vec![7u8; size]);
        let id = store::from_hex(&id).unwrap();
        let server = LoopbackServer::start(Arc::downgrade(&s), quick()).unwrap();
        for take_back in [false, true] {
            let thumb = server.thumb_url(&id, Duration::from_secs(60)).unwrap();
            let host = format!("127.0.0.1:{}", server.port());
            let path = thumb.as_str().split_once(&host).unwrap().1.to_owned();
            let mut client = TcpStream::connect(&host).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            client.write_all(request.as_bytes()).unwrap();
            let mut first = [0u8; 1024];
            client.read_exact(&mut first).unwrap();
            let kept = (!take_back).then_some(thumb);
            thread::sleep(WRITE_POLL_SLICE * 2);
            let mut rest = Vec::new();
            let _ = client.read_to_end(&mut rest);
            assert_eq!(rest.len() < size - 1024, take_back, "{}", rest.len());
            drop(kept);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_owner_of_a_connection_is_found() {
        let list = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            \x20  0: 0100007F:9C40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 1 1 0 100 0 0 10 0\n\
            \x20  1: 0100007F:9C40 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1001        0 2 1 0 20 4 30 10 -1\n\
            \x20  2: 0100007F:D431 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1002        0 3 1 0 20 4 30 10 -1\n";
        let list = if cfg!(target_endian = "little") {
            list.to_owned()
        } else {
            list.replace("0100007F", "7F000001")
        };
        let client = |port| std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        assert_eq!(owner_of(&list, client(0xD431), 0x9C40), Some(1002));
        assert_eq!(owner_of(&list, client(0x9C40), 0xD431), Some(1001));
        assert_eq!(owner_of(&list, client(0xD432), 0x9C40), None);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let _client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        let (stream, _) = listener.accept().unwrap();
        assert!(!is_of_another_user(&stream, port));
        // Its own end is not one that connected to this port.
        assert!(is_of_another_user(&stream, port ^ 1));
    }

    #[test]
    fn a_trickling_client_is_cut_at_the_head_deadline() {
        let tmp = tempfile::tempdir().unwrap();
        let s = session(tmp.path());
        let limits = Limits {
            read_timeout: Duration::from_millis(150),
            head_deadline: Duration::from_millis(320),
            write_timeout: Duration::from_secs(2),
        };
        let server = LoopbackServer::start(Arc::downgrade(&s), limits).unwrap();
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, server.port())).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(60)))
            .unwrap();
        let started = std::time::Instant::now();
        // One byte every 60 ms never trips the 150 ms per-read timeout, but the
        // 320 ms head deadline cuts the connection.
        let mut buf = [0u8; 64];
        let closed_at = loop {
            assert!(started.elapsed() < Duration::from_secs(3), "never cut");
            if client.write_all(b"G").is_err() {
                break started.elapsed();
            }
            match client.read(&mut buf) {
                Ok(0) => break started.elapsed(),
                Ok(_) => panic!("no reply expected"),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => break started.elapsed(),
            }
        };
        assert!(closed_at >= Duration::from_millis(250), "{closed_at:?}");
        assert!(closed_at < Duration::from_secs(2), "{closed_at:?}");
    }

    #[test]
    fn a_thumb_url_opens_only_its_video_and_only_while_held() {
        let tmp = tempfile::tempdir().unwrap();
        let s = session(tmp.path());
        let a = add(&s, "a.mp4", b"\x00first video");
        let b = add(&s, "b.mp4", b"\x00second video");
        let server = LoopbackServer::start(Arc::downgrade(&s), quick()).unwrap();
        let port = server.port();
        let id_a = store::from_hex(&a).unwrap();
        let thumb = server.thumb_url(&id_a, Duration::from_secs(60)).unwrap();
        let path_a = thumb
            .as_str()
            .split_once(&format!(":{port}"))
            .unwrap()
            .1
            .to_owned();
        let session_token = server.base_url().split('/').nth(4).unwrap().to_owned();
        assert!(!thumb.as_str().contains(&session_token));
        let (status, _, body) = get(&server, &path_a, "");
        assert_eq!((status, body.as_slice()), (200, &b"\x00first video"[..]));
        // The same token for another video: refused like any unknown path.
        let path_b = path_a.replace(&a, &b);
        assert_eq!(get(&server, &path_b, "").0, 404);
        // Revoked once dropped.
        drop(thumb);
        assert_eq!(get(&server, &path_a, "").0, 404);
        // And it expires on its own.
        let short = server.thumb_url(&id_a, Duration::from_millis(1)).unwrap();
        thread::sleep(Duration::from_millis(20));
        let path = short
            .as_str()
            .split_once(&format!(":{port}"))
            .unwrap()
            .1
            .to_owned();
        assert_eq!(get(&server, &path, "").0, 404);
    }

    #[test]
    fn locked_vault_is_refused_and_stop_closes_the_port() {
        let tmp = tempfile::tempdir().unwrap();
        let s = session(tmp.path());
        let id = add(&s, "clip.mp4", b"\x00123456789");
        let server = LoopbackServer::start(Arc::downgrade(&s), quick()).unwrap();
        let path = video_path(&server, &id);
        assert_eq!(get(&server, &path, "").0, 200);

        // Lock part 1: the session is marked closed (in-flight requests and thumb grants).
        let id_bytes = store::from_hex(&id).unwrap();
        let thumb = server
            .thumb_url(&id_bytes, Duration::from_secs(60))
            .unwrap();
        let thumb_path = thumb
            .as_str()
            .split_once(&format!(":{}", server.port()))
            .unwrap()
            .1
            .to_owned();
        s.closed.store(true, Ordering::SeqCst);
        assert_eq!(get(&server, &path, "").0, 401);
        assert_eq!(get(&server, &thumb_path, "").0, 401);
        drop(thumb);
        // Lock part 2: the session is gone; the weak link can't revive it.
        drop(s);
        assert_eq!(get(&server, &path, "").0, 401);

        // Lock part 3: the server stops and nothing listens any more.
        let port = server.port();
        server.stop();
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err());
    }

    #[test]
    fn big_videos_are_streamed_whole_in_pieces() {
        for alg in Algorithm::ALL {
            let tmp = tempfile::tempdir().unwrap();
            let s = big_session_with(tmp.path(), alg);
            let size = 2 * MAX_RESPONSE_BYTES as usize + 12_345;
            let data: Vec<u8> = (0..size).map(|i| (i * 31 % 253) as u8).collect();
            let id = add(&s, "big.webm", &data);
            let server = LoopbackServer::start(Arc::downgrade(&s), quick()).unwrap();
            let path = video_path(&server, &id);

            let (status, head, body) = get(&server, &path, "");
            assert_eq!(status, 200);
            assert!(head.contains(&format!("Content-Length: {size}")), "{head}");
            assert!(body == data, "whole file, byte for byte");

            let from = MAX_RESPONSE_BYTES as usize - 7; // crosses piece boundaries
            let (status, head, body) = get(&server, &path, &format!("Range: bytes={from}-\r\n"));
            assert_eq!(status, 206);
            let last = size - 1;
            assert!(
                head.contains(&format!("Content-Range: bytes {from}-{last}/{size}")),
                "{head}"
            );
            assert!(body == data[from..], "the rest of the file");
        }
    }

    #[test]
    fn stop_cuts_a_stream_that_is_waiting_for_a_paused_player() {
        let tmp = tempfile::tempdir().unwrap();
        let s = big_session_with(tmp.path(), Algorithm::DEFAULT);
        let data = vec![1u8; 3 * MAX_RESPONSE_BYTES as usize];
        let id = add(&s, "big.webm", &data);
        // A long write timeout, like the real one: only stop() can end it.
        let limits = Limits {
            read_timeout: Duration::from_secs(2),
            head_deadline: Duration::from_secs(4),
            write_timeout: Duration::from_secs(600),
        };
        let server = LoopbackServer::start(Arc::downgrade(&s), limits).unwrap();
        let port = server.port();
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        let path = video_path(&server, &id);
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        client.write_all(req.as_bytes()).unwrap();
        // Read a little, then "pause": the server blocks on its write.
        let mut first = [0u8; 4096];
        client.read_exact(&mut first).unwrap();
        thread::sleep(Duration::from_millis(60));
        assert_eq!(server.shared.active.load(Ordering::SeqCst), 1);

        // Lock: the server stops and must cut the connection right away.
        let started = std::time::Instant::now();
        let shared = server.shared.clone();
        server.stop();
        let mut rest = Vec::new();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = client.read_to_end(&mut rest);
        assert!(
            rest.len() + first.len() < data.len(),
            "the answer was cut short"
        );
        assert!(started.elapsed() < Duration::from_secs(3));
        // ...and its thread has finished.
        for _ in 0..50 {
            if shared.active.load(Ordering::SeqCst) == 0 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(shared.active.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_woken_but_busy_idle_worker_does_not_strand_the_next_request() {
        // One idle worker, already woken for connection A, and B queued too:
        // B needs a worker of its own.
        assert!(needs_worker(2, 1, 1));
        assert!(!needs_worker(1, 1, 1));
        assert!(needs_worker(1, 0, 0));
        assert!(!needs_worker(3, 0, MAX_CONNECTIONS));
    }

    #[test]
    fn a_held_video_stream_does_not_delay_the_next_request() {
        let tmp = tempfile::tempdir().unwrap();
        let s = big_session_with(tmp.path(), Algorithm::DEFAULT);
        let big = vec![7u8; 3 * MAX_RESPONSE_BYTES as usize];
        let big_id = add(&s, "big.webm", &big);
        let small: Vec<u8> = (0..500u32).map(|i| (i % 251) as u8).collect();
        let small_id = add(&s, "small.webm", &small);
        let limits = Limits {
            read_timeout: Duration::from_secs(2),
            head_deadline: Duration::from_secs(4),
            write_timeout: Duration::from_secs(600),
        };
        let server = LoopbackServer::start(Arc::downgrade(&s), limits).unwrap();
        let port = server.port();
        let big_path = video_path(&server, &big_id);
        let small_path = video_path(&server, &small_id);
        // A first request leaves an idle worker behind (the racy case).
        assert_eq!(get(&server, &small_path, "").0, 200);
        for round in 0..3 {
            thread::sleep(Duration::from_millis(20)); // let the worker go idle
            // A: a player that reads a little, then pauses (holds a worker).
            let mut held = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            let req = format!("GET {big_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
            held.write_all(req.as_bytes()).unwrap();
            // B: right behind it, must be answered promptly.
            let started = std::time::Instant::now();
            let (status, _, body) = get(&server, &small_path, "");
            assert_eq!((status, body.len()), (200, small.len()), "round {round}");
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "round {round}: second request waited {:?}",
                started.elapsed()
            );
            let mut first = [0u8; 4096];
            held.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            held.read_exact(&mut first).unwrap();
            drop(held); // the paused player goes away; its worker ends
        }
        server.stop();
    }
}
