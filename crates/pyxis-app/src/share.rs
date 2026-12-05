//! Android share sheet ("Share → Pyxis"): the files waiting to be imported.
//!
//! Another app hands us `content://` addresses (ACTION_SEND /
//! ACTION_SEND_MULTIPLE). MainActivity collects them (android-patches/
//! PyxisPlugin.kt) and Rust takes them over with `takeShared`. This module is
//! the pure, unit-tested part: which addresses are accepted, how many, and
//! how long they wait.
//!
//! Rules:
//! * **Memory only.** The list lives in this struct and nowhere else: never
//!   written to disk, never logged, never sent to the page (the page only
//!   ever sees how many). Killing the app forgets it.
//! * **Only `content://` from other apps.** `file://` and every other scheme
//!   are refused (a `file://` address from another app could point at
//!   Pyxis's own private files, the classic "share a path into the app"
//!   trick), and so is any address served by Pyxis itself.
//! * **Limits.** At most [`MAX_SHARED`] files and [`MAX_URI_CHARS`] per
//!   address; extra ones are counted as refused, not kept.
//! * **Not for long.** Android's read permission for a shared file is
//!   temporary, so a list older than [`SHARED_VALID_FOR`] is dropped. It is
//!   also dropped when an unlocked vault locks (lib.rs `lock`), so shared
//!   files never wait across a lock that happened after they arrived.
//! * It has nothing to do with the picker guard (picker.rs): arriving shares
//!   neither take nor release a picker ticket.

// Only Android uses all of it (a computer's inbox simply stays empty).
#![cfg_attr(not(target_os = "android"), allow(dead_code))]

use std::time::{Duration, Instant};

/// The most files one share (or several shares before unlocking) may hold.
pub(crate) const MAX_SHARED: usize = 500;

/// At most this many bytes of shared files are imported at a time (a
/// sanity cap; the vault's disk is the real limit).
pub(crate) const MAX_SHARED_BYTES: u64 = 32 << 30;

/// Longer addresses than this are not real shares.
pub(crate) const MAX_URI_CHARS: usize = 4096;

/// How long shared files wait for the vault to be unlocked.
pub(crate) const SHARED_VALID_FOR: Duration = Duration::from_secs(30 * 60);

/// Pyxis's own package / authority prefix (tauri.conf.json identifier).
pub(crate) const OWN_AUTHORITY: &str = "dev.pyxis.app";

/// Why an address was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    NotContent,
    OwnFile,
    TooLong,
    TooMany,
    Duplicate,
}

/// Is `uri` something we accept from another app?
pub(crate) fn check_shared_uri(uri: &str) -> Result<(), Refusal> {
    if uri.chars().count() > MAX_URI_CHARS {
        return Err(Refusal::TooLong);
    }
    let Some(rest) = uri.strip_prefix("content://") else {
        return Err(Refusal::NotContent);
    };
    // No control characters, spaces or a missing authority.
    if rest.is_empty() || uri.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(Refusal::NotContent);
    }
    // The authority ends at the first '/', '?' or '#' (as in any URI); it
    // may carry "user@" (a multi-user prefix like "0@media"), which we
    // strip for the check.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    if host.is_empty() {
        return Err(Refusal::NotContent);
    }
    let lower = host.to_ascii_lowercase();
    if lower == OWN_AUTHORITY || lower.starts_with(&format!("{OWN_AUTHORITY}.")) {
        return Err(Refusal::OwnFile);
    }
    Ok(())
}

/// What `accept` did with a batch.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Accepted {
    pub added: usize,
    pub refused: usize,
}

/// Shared files waiting for an unlocked vault (memory only).
#[derive(Debug, Default)]
pub(crate) struct SharedInbox {
    uris: Vec<String>,
    /// When the oldest waiting file arrived.
    since: Option<Instant>,
}

impl SharedInbox {
    /// Adds a batch from Android at `now`.
    pub(crate) fn accept(&mut self, uris: Vec<String>, now: Instant) -> Accepted {
        self.expire(now);
        let mut out = Accepted::default();
        for uri in uris {
            let verdict = check_shared_uri(&uri).and_then(|()| {
                if self.uris.contains(&uri) {
                    Err(Refusal::Duplicate)
                } else if self.uris.len() >= MAX_SHARED {
                    Err(Refusal::TooMany)
                } else {
                    Ok(())
                }
            });
            match verdict {
                Ok(()) => {
                    self.uris.push(uri);
                    out.added += 1;
                }
                // A duplicate is simply the same file again: not a refusal.
                Err(Refusal::Duplicate) => {}
                Err(_) => out.refused += 1,
            }
        }
        if out.added > 0 && self.since.is_none() {
            self.since = Some(now);
        }
        out
    }

    /// How many files are waiting at `now`.
    pub(crate) fn count(&mut self, now: Instant) -> usize {
        self.expire(now);
        self.uris.len()
    }

    /// Takes the whole list (it is used at most once).
    pub(crate) fn take(&mut self, now: Instant) -> Vec<String> {
        self.expire(now);
        self.since = None;
        std::mem::take(&mut self.uris)
    }

    /// Forgets everything (lock, "Discard").
    pub(crate) fn clear(&mut self) {
        self.uris.clear();
        self.since = None;
    }

    fn expire(&mut self, now: Instant) {
        if self
            .since
            .is_some_and(|t| now.saturating_duration_since(t) >= SHARED_VALID_FOR)
        {
            self.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(n: usize) -> String {
        format!("content://media/external/images/media/{n}")
    }

    #[test]
    fn only_content_addresses_from_other_apps_are_accepted() {
        assert_eq!(check_shared_uri(&uri(1)), Ok(()));
        assert_eq!(
            check_shared_uri("content://0@media/external/images/media/5"),
            Ok(())
        );
        assert_eq!(
            check_shared_uri("content://com.android.providers.downloads.documents/document/12"),
            Ok(())
        );
        for bad in [
            "file:///data/data/dev.pyxis.app/files/vaults/a/vault.pxh",
            "file:///sdcard/x.jpg",
            "http://example.com/x.jpg",
            "content://",
            "content:///no-authority",
            "content://media/a b.jpg",
            "content://media/a\nb.jpg",
            "CONTENT://media/1",
        ] {
            assert_eq!(check_shared_uri(bad), Err(Refusal::NotContent), "{bad}");
        }
        for own in [
            "content://dev.pyxis.app/x",
            "content://dev.pyxis.app.fileprovider/x",
            "content://0@DEV.PYXIS.APP/x",
            "content://dev.pyxis.app?x=1",
            "content://dev.pyxis.app#x",
        ] {
            assert_eq!(check_shared_uri(own), Err(Refusal::OwnFile), "{own}");
        }
        // Someone else's authority that merely starts with our name.
        assert_eq!(check_shared_uri("content://dev.pyxis.apple/x"), Ok(()));
        let long = format!("content://media/{}", "a".repeat(MAX_URI_CHARS));
        assert_eq!(check_shared_uri(&long), Err(Refusal::TooLong));
    }

    #[test]
    fn the_list_waits_then_is_taken_once() {
        let t0 = Instant::now();
        let mut inbox = SharedInbox::default();
        let got = inbox.accept(vec![uri(1), uri(2), "file:///x".into(), uri(1)], t0);
        assert_eq!(
            got,
            Accepted {
                added: 2,
                refused: 1
            }
        );
        assert_eq!(inbox.count(t0), 2);
        // A second share before unlocking adds to it.
        inbox.accept(vec![uri(3)], t0 + Duration::from_secs(60));
        assert_eq!(inbox.count(t0 + Duration::from_secs(61)), 3);
        let taken = inbox.take(t0 + Duration::from_secs(62));
        assert_eq!(taken, vec![uri(1), uri(2), uri(3)]);
        assert_eq!(inbox.count(t0 + Duration::from_secs(63)), 0);
        assert!(inbox.take(t0 + Duration::from_secs(64)).is_empty());
    }

    #[test]
    fn the_list_expires_and_is_dropped_on_clear() {
        let t0 = Instant::now();
        let mut inbox = SharedInbox::default();
        inbox.accept(vec![uri(1)], t0);
        // Measured from the OLDEST file: a later share doesn't extend it.
        inbox.accept(vec![uri(2)], t0 + SHARED_VALID_FOR - Duration::from_secs(1));
        assert_eq!(
            inbox.count(t0 + SHARED_VALID_FOR - Duration::from_millis(1)),
            2
        );
        assert_eq!(inbox.count(t0 + SHARED_VALID_FOR), 0);
        assert!(inbox.take(t0 + SHARED_VALID_FOR).is_empty());
        // After expiry, a new share starts a new clock.
        let t1 = t0 + SHARED_VALID_FOR * 2;
        inbox.accept(vec![uri(3)], t1);
        assert_eq!(inbox.count(t1 + Duration::from_secs(1)), 1);
        inbox.clear();
        assert_eq!(inbox.count(t1 + Duration::from_secs(2)), 0);
    }

    #[test]
    fn at_most_max_shared_files_wait() {
        let t0 = Instant::now();
        let mut inbox = SharedInbox::default();
        let got = inbox.accept((0..MAX_SHARED + 7).map(uri).collect(), t0);
        assert_eq!(got.added, MAX_SHARED);
        assert_eq!(got.refused, 7);
        assert_eq!(inbox.accept(vec![uri(99_999)], t0).refused, 1);
        assert_eq!(inbox.count(t0), MAX_SHARED);
    }

    #[test]
    fn shares_do_not_touch_the_picker_guard() {
        use crate::picker::{OnSuspend, PickerGuard};
        let t0 = Instant::now();
        let guard = PickerGuard::default();
        let mut inbox = SharedInbox::default();
        // A share arriving while a picker is open: the guard still holds...
        let ticket = guard.begin_at(t0);
        inbox.accept(vec![uri(1)], t0);
        assert!(matches!(guard.on_suspend(t0), OnSuspend::Skip { .. }));
        drop(ticket);
        // ...and once the picker is back, a share doesn't open a new grace.
        inbox.accept(vec![uri(2)], t0);
        inbox.take(t0);
        assert_eq!(guard.on_suspend(t0), OnSuspend::Lock);
    }

    #[test]
    fn an_empty_or_all_refused_share_starts_no_clock() {
        let t0 = Instant::now();
        let mut inbox = SharedInbox::default();
        inbox.accept(vec!["file:///x".into()], t0);
        assert_eq!(inbox.since, None);
        inbox.accept(vec![uri(1)], t0 + SHARED_VALID_FOR);
        assert_eq!(
            inbox.count(t0 + SHARED_VALID_FOR + Duration::from_secs(1)),
            1
        );
    }
}
