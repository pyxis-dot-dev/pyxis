//! Secure, offline, in-vault UTF-8 text and Markdown editor backend.
//!
//! Security invariants:
//! * Zero plaintext ever touches disk: reads decrypt strictly into `Zeroizing`
//!   RAM buffers, and saves encrypt directly into `vault.pxc` via atomic
//!   copy-on-write superblock commits (`Container::replace_content` /
//!   `Container::add_from_reader`) with fresh per-page random nonces.
//! * Strict size ceiling (`MAX_TEXT_BYTES`, 16 MiB), binary NUL-byte rejection,
//!   UTF-8 validation, and safe path confinement (`pyxis_core::ops`).

use crate::errors::AppError;
use crate::{AppService, EntryInfo};
use pyxis_core::container::EntryKind;
use pyxis_core::problem::Problem;
use pyxis_core::store;
use pyxis_core::vault::clean_entry_path;
use serde::Serialize;
use std::io::Cursor;
use std::sync::atomic::Ordering;
use zeroize::Zeroizing;

/// Maximum UTF-8 text file size accepted by the in-vault text editor (16 MiB).
pub const MAX_TEXT_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum number of full-text search hits returned per query.
const MAX_TEXT_SEARCH_HITS: usize = 200;

/// One matching text/Markdown note from an in-vault full-text search.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TextSearchHit {
    pub entry_id: String,
    pub name: String,
    /// 1-based line number of the first matching line in the file.
    pub line_number: u32,
    /// Total number of matching lines in this file.
    pub match_count: u32,
    /// Trimmed excerpt around the first match on `line_number`.
    pub snippet: String,
}

fn build_snippet(line: &str, needle_lower: &str) -> String {
    const MAX_CHARS: usize = 160;
    let trimmed = line.trim();
    if trimmed.chars().count() <= MAX_CHARS {
        return trimmed.to_owned();
    }
    let lower = trimmed.to_lowercase();
    let match_char_idx = lower
        .find(needle_lower)
        .map(|byte_idx| lower[..byte_idx].chars().count())
        .unwrap_or(0);
    let chars: Vec<char> = trimmed.chars().collect();
    let total = chars.len();
    let start = match_char_idx.saturating_sub(45);
    let end = (start + MAX_CHARS).min(total);
    let mut out = String::with_capacity(MAX_CHARS + 6);
    if start > 0 {
        out.push('…');
    }
    for &c in &chars[start..end] {
        out.push(c);
    }
    if end < total {
        out.push('…');
    }
    out
}

impl AppService {
    /// Decrypts a vault entry directly into RAM and returns its UTF-8 text,
    /// wiped when the caller is done (`Zeroizing`). Rejects oversized
    /// files, binary payloads containing NUL bytes, and non-UTF-8 byte
    /// sequences cleanly.
    pub fn read_text_file(&self, entry_id_hex: &str) -> Result<Zeroizing<String>, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let id = store::from_hex(entry_id_hex)
            .ok_or_else(|| AppError::with(Problem::InvalidInput, "Invalid entry id."))?;
        let (_name, size) = session.container_meta(&id)?;
        if size > MAX_TEXT_BYTES {
            return Err(AppError::with(
                Problem::InvalidInput,
                format!(
                    "File is too large to open in the text editor (limit {} MiB).",
                    MAX_TEXT_BYTES / (1024 * 1024),
                ),
            ));
        }

        let mut raw = session.container_read(&id)?;
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        decrypted_text(&mut raw)
    }

    /// Atomically replaces the contents of an existing text entry inside the
    /// encrypted container, preserving its entry ID, path, and tags.
    pub fn save_text_file(
        &self,
        entry_id_hex: &str,
        content: Zeroizing<String>,
    ) -> Result<EntryInfo, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let id = store::from_hex(entry_id_hex)
            .ok_or_else(|| AppError::with(Problem::InvalidInput, "Invalid entry id."))?;
        let byte_len = content.len() as u64;
        if byte_len > MAX_TEXT_BYTES {
            return Err(AppError::with(
                Problem::InvalidInput,
                format!(
                    "Text is too large to save in the editor (limit {} MiB).",
                    MAX_TEXT_BYTES / (1024 * 1024),
                ),
            ));
        }
        session.container_replace_content(&id, content.as_bytes())?;
        session.container_entry_info(&id)
    }

    /// Creates a new UTF-8 text/Markdown file inside `folder` (vault-relative,
    /// empty string for root) and returns its [`EntryInfo`].
    pub fn create_text_file(
        &self,
        folder: String,
        file_name: String,
        content: Zeroizing<String>,
    ) -> Result<EntryInfo, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let byte_len = content.len() as u64;
        if byte_len > MAX_TEXT_BYTES {
            return Err(AppError::with(
                Problem::InvalidInput,
                format!(
                    "Text is too large to save in the editor (limit {} MiB).",
                    MAX_TEXT_BYTES / (1024 * 1024),
                ),
            ));
        }

        let trimmed_name = file_name.trim();
        if trimmed_name.is_empty()
            || trimmed_name == "."
            || trimmed_name == ".."
            || trimmed_name.contains('/')
            || trimmed_name.contains('\\')
        {
            return Err(AppError::with(
                Problem::InvalidInput,
                "Please enter a valid file name without slashes.",
            ));
        }

        let folder_trimmed = folder.trim().trim_matches('/');
        let raw_path = if folder_trimmed.is_empty() {
            trimmed_name.to_owned()
        } else {
            format!("{folder_trimmed}/{trimmed_name}")
        };
        let clean_path = clean_entry_path(&raw_path).ok_or_else(|| {
            AppError::with(Problem::InvalidInput, "That file name is not a safe path.")
        })?;

        let bytes = content.as_bytes();
        let mut cursor = Cursor::new(bytes);
        let id = session.container_add_from_reader(&clean_path, byte_len, &mut cursor)?;
        session.container_entry_info(&id)
    }

    /// Scans all decrypted text/Markdown entries inside the unlocked vault in
    /// RAM for case-insensitive matches of `query`, returning 1-based line
    /// numbers and excerpts. Zero plaintext is ever written to disk.
    pub fn search_text_files(&self, query: &str) -> Result<Vec<TextSearchHit>, AppError> {
        let session = self.current_session().ok_or_else(AppError::locked)?;
        if session.closed.load(Ordering::SeqCst) {
            return Err(AppError::locked());
        }
        let needle = query.trim();
        if needle.is_empty() {
            return Ok(Vec::new());
        }
        let needle_lower = needle.to_lowercase();

        let mut candidates: Vec<_> = session
            .container_list()?
            .into_iter()
            .filter(|e| {
                e.kind == EntryKind::File
                    && crate::media::kind_of(&e.name) == "text"
                    && e.size > 0
                    && e.size <= MAX_TEXT_BYTES
            })
            .collect();
        candidates.sort_by_key(|a| a.name.to_lowercase());

        let mut hits = Vec::new();
        for entry in candidates {
            if session.closed.load(Ordering::SeqCst) {
                return Err(AppError::locked());
            }
            if hits.len() >= MAX_TEXT_SEARCH_HITS {
                break;
            }
            let raw = match session.container_read(&entry.id) {
                Ok(raw) => raw,
                Err(_) if session.closed.load(Ordering::SeqCst) => return Err(AppError::locked()),
                Err(e) if e.code == Problem::Unreachable.code() => return Err(e),
                Err(_) => continue,
            };
            let raw = Zeroizing::new(raw);
            if raw.contains(&0u8) {
                continue;
            }
            let Ok(text) = std::str::from_utf8(raw.as_slice()) else {
                continue;
            };

            let mut first_line: Option<(u32, String)> = None;
            let mut match_count: u32 = 0;
            for (idx, line) in text.lines().enumerate() {
                if line.to_lowercase().contains(&needle_lower) {
                    match_count = match_count.saturating_add(1);
                    if first_line.is_none() {
                        first_line = Some((
                            u32::try_from(idx + 1).unwrap_or(u32::MAX),
                            build_snippet(line, &needle_lower),
                        ));
                    }
                }
            }
            if let Some((line_number, snippet)) = first_line {
                hits.push(TextSearchHit {
                    entry_id: store::to_hex(&entry.id),
                    name: entry.name,
                    line_number,
                    match_count,
                    snippet,
                });
            }
        }

        Ok(hits)
    }
}

/// Decrypted bytes as text for the editor or a read-only viewer: refuses
/// binary (NUL) and non-UTF-8 data. Converts IN PLACE: no second, unwiped
/// copy of the plaintext. `String::from_utf8` validates before moving, and
/// on the error path the taken bytes are re-wrapped and dropped.
pub(crate) fn decrypted_text(raw: &mut Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, AppError> {
    if raw.contains(&0u8) {
        return Err(AppError::with(
            Problem::InvalidInput,
            "This file appears to be binary and cannot be opened in the text editor.",
        ));
    }
    if std::str::from_utf8(raw).is_err() {
        return Err(AppError::with(
            Problem::InvalidInput,
            "This file is not valid UTF-8 text and cannot be opened in the text editor.",
        ));
    }
    let bytes = std::mem::take(&mut **raw);
    match String::from_utf8(bytes) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(e) => {
            let _wipe = Zeroizing::new(e.into_bytes());
            Err(AppError::with(
                Problem::InvalidInput,
                "This file is not valid UTF-8 text and cannot be opened in the text editor.",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Session;
    use crate::providers::HostProviders;
    use pyxis_core::container::Container;
    use pyxis_core::vault::Algorithm;
    use std::sync::Arc;
    use tempfile::TempDir;

    fn setup_service() -> (TempDir, Arc<AppService>) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("cfg");
        let data = dir.path().join("data");
        let vault_dir = dir.path().join("vault");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&vault_dir).unwrap();
        let (_h, key, lock, container) = Container::create_for_tests(
            &vault_dir,
            b"text-editor-test-pw",
            Algorithm::DEFAULT,
            4096,
            64,
        )
        .unwrap();
        let providers = HostProviders {
            paths: Arc::new(crate::providers::StaticPathsProvider {
                config_dir: Some(cfg),
                data_dir: Some(data),
            }),
            ..HostProviders::default()
        };
        let service = AppService::new(providers);
        let session = Arc::new(Session::new(vault_dir, key, lock, container));
        *crate::guard(&service.session) = Some(session);
        (dir, service)
    }

    #[test]
    fn create_read_and_save_text_preserves_id_and_tags() {
        let (_dir, svc) = setup_service();
        let created = svc
            .create_text_file(
                "Notes".into(),
                "journal.md".into(),
                Zeroizing::new("# Day 1\nHello 🌍".into()),
            )
            .unwrap();
        assert_eq!(created.name, "Notes/journal.md");
        assert_eq!(created.kind, "text");
        assert_eq!(created.size, "# Day 1\nHello 🌍".len() as u64);

        // Attach a tag and verify saving preserves both ID and tag.
        svc.tags_add(
            vec![crate::files::ItemRef::Entry {
                id: created.id.clone(),
            }],
            "personal".into(),
        )
        .unwrap();

        let text = svc.read_text_file(&created.id).unwrap();
        assert_eq!(*text, "# Day 1\nHello 🌍");

        let updated = svc
            .save_text_file(&created.id, Zeroizing::new("# Day 1\nUpdated note!".into()))
            .unwrap();
        assert_eq!(updated.id, created.id);
        assert_eq!(updated.name, "Notes/journal.md");
        assert_eq!(updated.size, "# Day 1\nUpdated note!".len() as u64);
        assert_eq!(updated.tags, vec!["personal".to_string()]);
        assert_eq!(
            *svc.read_text_file(&created.id).unwrap(),
            "# Day 1\nUpdated note!"
        );

        // Empty save works cleanly.
        let cleared = svc
            .save_text_file(&created.id, Zeroizing::new(String::new()))
            .unwrap();
        assert_eq!(cleared.size, 0);
        assert_eq!(*svc.read_text_file(&created.id).unwrap(), "");
    }

    #[test]
    fn rejects_binary_invalid_utf8_duplicates_traversal_and_locked_state() {
        let (_dir, svc) = setup_service();
        let session = svc.current_session().unwrap();
        let bin_id = session
            .container_add_from_reader("blob.txt", 4, &mut Cursor::new(&[b'a', 0u8, b'b', b'c']))
            .unwrap();
        let bad_utf8_id = session
            .container_add_from_reader("bad.txt", 2, &mut Cursor::new(&[0xFFu8, 0xFEu8]))
            .unwrap();

        let bin_err = svc.read_text_file(&store::to_hex(&bin_id)).unwrap_err();
        assert_eq!(bin_err.code, "invalid-input");
        assert!(bin_err.message.contains("binary"));

        let utf8_err = svc
            .read_text_file(&store::to_hex(&bad_utf8_id))
            .unwrap_err();
        assert_eq!(utf8_err.code, "invalid-input");
        assert!(utf8_err.message.contains("UTF-8"));

        // Traversal and bad file names refused.
        for bad in ["", "   ", ".", "..", "../escape.txt", "a/b.txt", "a\\b.txt"] {
            let err = svc
                .create_text_file(String::new(), bad.into(), Zeroizing::new("x".into()))
                .unwrap_err();
            assert_eq!(
                err.code, "invalid-input",
                "expected invalid-input for {bad:?}"
            );
        }

        // Duplicate name refused cleanly.
        svc.create_text_file(
            String::new(),
            "dup.md".into(),
            Zeroizing::new("first".into()),
        )
        .unwrap();
        let dup_err = svc
            .create_text_file(
                String::new(),
                "dup.md".into(),
                Zeroizing::new("second".into()),
            )
            .unwrap_err();
        assert_eq!(dup_err.code, "already-exists");

        // Lock cuts off reads, saves, and creates immediately.
        let ending = svc.begin_end_session();
        ending.finish(&svc, crate::DrainOps::Yes);
        assert_eq!(
            svc.read_text_file(&store::to_hex(&bin_id))
                .unwrap_err()
                .code,
            "vault-locked"
        );
        assert_eq!(
            svc.save_text_file(&store::to_hex(&bin_id), Zeroizing::new("x".into()))
                .unwrap_err()
                .code,
            "vault-locked"
        );
        assert_eq!(
            svc.create_text_file(String::new(), "n.txt".into(), Zeroizing::new("x".into()))
                .unwrap_err()
                .code,
            "vault-locked"
        );
    }

    #[test]
    fn search_text_files_finds_case_insensitive_hits_and_skips_binary() {
        let (_dir, svc) = setup_service();
        let n1 = svc
            .create_text_file(
                "Notes".into(),
                "alpha.md".into(),
                Zeroizing::new(
                    "Line one\nSecret Recovery Phrase here\nAnother recovery mention".into(),
                ),
            )
            .unwrap();
        let _n2 = svc
            .create_text_file(
                "Notes".into(),
                "beta.txt".into(),
                Zeroizing::new("Nothing matching".into()),
            )
            .unwrap();
        let n3 = svc
            .create_text_file(
                String::new(),
                "checklist.md".into(),
                Zeroizing::new("Buy milk\nCheck RECOVERY key\nDone".into()),
            )
            .unwrap();
        // Add a binary file with .txt extension and an image: both must be skipped.
        let session = svc.current_session().unwrap();
        session
            .container_add_from_reader("bin.txt", 12, &mut Cursor::new(b"recovery\0bin"))
            .unwrap();
        session
            .container_add_from_reader("pic.jpg", 8, &mut Cursor::new(b"recovery"))
            .unwrap();

        assert!(svc.search_text_files("   ").unwrap().is_empty());

        let hits = svc.search_text_files("recovery").unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].entry_id, n3.id);
        assert_eq!(hits[0].line_number, 2);
        assert_eq!(hits[0].match_count, 1);
        assert!(hits[0].snippet.contains("RECOVERY"));

        assert_eq!(hits[1].entry_id, n1.id);
        assert_eq!(hits[1].line_number, 2);
        assert_eq!(hits[1].match_count, 2);
        assert!(hits[1].snippet.contains("Secret Recovery Phrase"));

        // Lock cuts off search immediately.
        let ending = svc.begin_end_session();
        ending.finish(&svc, crate::DrainOps::Yes);
        assert_eq!(
            svc.search_text_files("recovery").unwrap_err().code,
            "vault-locked"
        );
    }
}
