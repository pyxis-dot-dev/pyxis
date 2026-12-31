//! Tags: user-chosen labels on entries ("beach", "Tax 2025", "Mum").
//!
//! Tags are stored as a table inside the container's encrypted index (see
//! docs/FORMAT.md), never in file names and never in plain text on disk.
//!
//! Table layout (all integers little-endian):
//!
//! ```text
//! tag count u32 (T, at most MAX_DISTINCT_TAGS)
//! T times:  length u8 | tag (UTF-8, normalized, see `normalize_tag`)
//! entry count u32 (E, at most MAX_TAGGED_ENTRIES)
//! E times:  entry id (16 bytes) | n u8 (1..=MAX_TAGS_PER_ENTRY)
//!           | n x u16 index into the tag list above
//! ```
//!
//! **Canonical**: tags are listed once each (no two equal ignoring case),
//! entry ids are in increasing order, each entry's tag indexes are in
//! increasing order without repeats, every listed tag is used, and nothing
//! follows the table. A table that breaks any rule is refused.

use crate::vault::{EntryId, ID_LEN};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
// Unicode NFC normalization. Why a crate? Normalization needs Unicode's
// composition tables (thousands of entries); writing those by hand would be
// error-prone. `unicode-normalization` is the standard, widely used crate
// (the `url`/`idna` crates already pulled it into the app's build).
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// At most this many characters in one tag (after normalization).
pub const MAX_TAG_CHARS: usize = 48;
/// ...and at most this many UTF-8 bytes (48 four-byte characters = 192),
/// which also keeps the stored length within one byte.
pub const MAX_TAG_BYTES: usize = 192;
/// At most this many tags on one entry.
pub const MAX_TAGS_PER_ENTRY: usize = 32;
/// At most this many different tags in one vault.
pub const MAX_DISTINCT_TAGS: usize = 10_000;
/// At most this many tagged entries.
pub const MAX_TAGGED_ENTRIES: usize = 1_000_000;

// ---- Errors -------------------------------------------------------------------

/// Why a tag the user typed was refused. Each has a plain message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagProblem {
    Empty,
    TooLong,
    /// A control character (tab, new line, ...).
    Control,
    /// A right-to-left/left-to-right override or isolate: these can make a
    /// tag LOOK like a different one ("evil" shown as "live").
    Bidi,
    /// An invisible character (zero-width space, soft hyphen...): two tags
    /// that look identical but aren't.
    Invisible,
}

impl fmt::Display for TagProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TagProblem::Empty => write!(f, "a tag can't be empty"),
            TagProblem::TooLong => write!(f, "a tag can have at most {MAX_TAG_CHARS} characters"),
            TagProblem::Control => {
                write!(
                    f,
                    "a tag can't contain control characters (tabs, line breaks)"
                )
            }
            TagProblem::Bidi => write!(
                f,
                "a tag can't contain text-direction control characters (they can disguise text)"
            ),
            TagProblem::Invisible => write!(
                f,
                "a tag can't contain invisible characters (zero-width spaces and similar)"
            ),
        }
    }
}

#[derive(Debug)]
pub enum TagError {
    /// The stored table breaks a rule (see "Canonical" above).
    Invalid(&'static str),
    /// A tag the user typed isn't allowed.
    BadTag(TagProblem),
    /// An entry already has `MAX_TAGS_PER_ENTRY` tags.
    TooManyOnEntry,
    /// The vault already has `MAX_DISTINCT_TAGS` different tags.
    TooManyTags,
    /// No tag with that name (rename/delete of something that isn't there).
    UnknownTag(String),
}

impl fmt::Display for TagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TagError::Invalid(why) => write!(f, "the stored tags are invalid ({why})"),
            TagError::BadTag(p) => write!(f, "{p}"),
            TagError::TooManyOnEntry => {
                write!(f, "an item can have at most {MAX_TAGS_PER_ENTRY} tags")
            }
            TagError::TooManyTags => {
                write!(
                    f,
                    "a vault can have at most {MAX_DISTINCT_TAGS} different tags"
                )
            }
            TagError::UnknownTag(t) => write!(f, "there is no tag \"{t}\""),
        }
    }
}

impl std::error::Error for TagError {}

// ---- Normalizing what the user typed -----------------------------------------------

/// Characters that change text direction. Bidi overrides can make "abc"
/// display as "cba", so a tag could pretend to be another one.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Invisible "format" characters: zero-width space/joiners, word joiner and
/// invisible operators, byte-order mark, soft hyphen, combining grapheme
/// joiner, Mongolian vowel separator, line/paragraph separators, and the
/// "tag characters" block (invisible letters used to smuggle text).
///
/// Cost of this rule: emoji sequences glued with a zero-width joiner (such as
/// some family emoji) are refused. Plain emoji (with or without the U+FE0F
/// emoji style selector) are fine.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Turns what the user typed into the stored form, or says why it can't be
/// a tag.
///
/// 1. Unicode NFC: "é" typed as e + accent and "é" as one character become
///    the same tag (they look identical, so they must BE identical).
/// 2. Refuse control, direction-changing and invisible characters.
/// 3. Trim, and squeeze runs of spaces to one space.
/// 4. 1 to `MAX_TAG_CHARS` characters (and at most `MAX_TAG_BYTES` bytes).
///
/// Upper/lower case is KEPT for display; comparisons ignore it (`tag_key`).
pub fn normalize_tag(input: &str) -> Result<String, TagProblem> {
    let nfc: String = input.nfc().collect();
    let mut out = String::with_capacity(nfc.len());
    let mut pending_space = false;
    for c in nfc.chars() {
        if is_bidi_control(c) {
            return Err(TagProblem::Bidi);
        }
        if is_invisible(c) {
            return Err(TagProblem::Invisible);
        }
        if c.is_control() {
            return Err(TagProblem::Control);
        }
        if c.is_whitespace() {
            // Remember the space; write ONE only before the next real
            // character (so leading/trailing spaces vanish too).
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(c);
    }
    if out.is_empty() {
        return Err(TagProblem::Empty);
    }
    if out.chars().count() > MAX_TAG_CHARS || out.len() > MAX_TAG_BYTES {
        return Err(TagProblem::TooLong);
    }
    Ok(out)
}

/// The form used to compare tags: "Beach", "BEACH" and "beach" are one tag.
/// Lower-casing can (rarely) un-normalize text, so NFC is applied again.
pub fn tag_key(tag: &str) -> String {
    tag.to_lowercase().nfc().collect()
}

// ---- The tags of one vault ----------------------------------------------------------

/// Every entry's tags, in memory.
#[derive(Default, Clone)]
pub struct Tags {
    /// Entry -> its tags (display form), sorted by `tag_key`, no repeats.
    by_id: BTreeMap<EntryId, Vec<String>>,
    /// Normalized tag key -> (display form, entry count), maintained incrementally.
    counts: BTreeMap<String, (String, usize)>,
    /// Changed since loaded/saved.
    dirty: bool,
}

impl std::fmt::Debug for Tags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tags")
            .field("distinct_tags", &self.counts.len())
            .field("tagged_entries", &self.by_id.len())
            .field("dirty", &self.dirty)
            .finish()
    }
}

impl Drop for Tags {
    /// Overwrite the decrypted tag names in RAM (best effort, as for names).
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for tags in self.by_id.values_mut() {
            for t in tags.iter_mut() {
                t.zeroize();
            }
        }
        for (disp, _) in self.counts.values_mut() {
            disp.zeroize();
        }
    }
}

fn dec_tag_counts(counts: &mut BTreeMap<String, (String, usize)>, tags: &[String]) {
    for t in tags {
        let key = tag_key(t);
        if let Some((_, n)) = counts.get_mut(&key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.remove(&key);
            }
        }
    }
}

fn inc_tag_counts(counts: &mut BTreeMap<String, (String, usize)>, tags: &[String]) {
    for t in tags {
        let key = tag_key(t);
        counts.entry(key).or_insert_with(|| (t.clone(), 0)).1 += 1;
    }
}

impl Tags {
    pub fn new() -> Tags {
        Tags::default()
    }

    /// The tags of one entry (empty if none).
    pub fn get(&self, id: &EntryId) -> &[String] {
        self.by_id.get(id).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Every entry that has at least one tag.
    pub fn iter(&self) -> impl Iterator<Item = (&EntryId, &Vec<String>)> {
        self.by_id.iter()
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// After a load-time prune: don't treat the in-memory drop as a change
    /// that must be written back.
    pub(crate) fn mark_clean(&mut self) {
        self.dirty = false;
    }

    /// Every distinct tag with how many entries carry it, sorted ignoring
    /// case (for the filter list).
    pub fn all(&self) -> Vec<(String, usize)> {
        self.counts.values().cloned().collect()
    }

    /// The distinct tags and their counts, recomputed from the entries
    /// themselves (not from the running `counts` cache). This is what gets
    /// stored, so a bookkeeping slip in `counts` can never write a table
    /// that the strict parser refuses (an "unused tag" would make the
    /// whole container index unreadable).
    fn recount(&self) -> BTreeMap<String, (String, usize)> {
        let mut counts: BTreeMap<String, (String, usize)> = BTreeMap::new();
        for tags in self.by_id.values() {
            inc_tag_counts(&mut counts, tags);
        }
        counts
    }

    /// Test hook: the running counts equal a fresh recount.
    #[cfg(test)]
    pub(crate) fn counts_match_recount(&self) -> bool {
        self.counts == self.recount()
    }

    /// Does the entry have this tag (ignoring case)?
    pub fn has(&self, id: &EntryId, tag: &str) -> bool {
        let key = tag_key(tag);
        self.get(id).iter().any(|t| tag_key(t) == key)
    }

    /// The display form already used for this tag anywhere, if any. Adding
    /// "BEACH" when "beach" exists reuses "beach": one tag, one spelling.
    fn existing_form(&self, key: &str) -> Option<String> {
        self.counts.get(key).map(|(form, _)| form.clone())
    }

    /// Adds `tag` to every entry in `ids`. Returns how many entries changed
    /// (entries that already had it are left alone).
    pub fn add(&mut self, ids: &[EntryId], tag: &str) -> Result<usize, TagError> {
        let tag = normalize_tag(tag).map_err(TagError::BadTag)?;
        let key = tag_key(&tag);
        let form = match self.existing_form(&key) {
            Some(form) => form,
            None => {
                if self.counts.len() >= MAX_DISTINCT_TAGS {
                    return Err(TagError::TooManyTags);
                }
                tag
            }
        };
        // Check every entry first, so a refusal changes nothing at all.
        for id in ids {
            let tags = self.get(id);
            if tags.len() >= MAX_TAGS_PER_ENTRY && !tags.iter().any(|t| tag_key(t) == key) {
                return Err(TagError::TooManyOnEntry);
            }
        }
        if self.by_id.len() + ids.len() > MAX_TAGGED_ENTRIES
            && ids.iter().any(|id| !self.by_id.contains_key(id))
        {
            return Err(TagError::Invalid("too many tagged items"));
        }
        let mut changed = 0;
        for id in ids {
            let tags = self.by_id.entry(*id).or_default();
            if !tags.iter().any(|t| tag_key(t) == key) {
                tags.push(form.clone());
                tags.sort_by_key(|t| tag_key(t));
                changed += 1;
            }
        }
        if changed > 0 {
            self.counts.entry(key).or_insert_with(|| (form, 0)).1 += changed;
            self.dirty = true;
        }
        Ok(changed)
    }

    /// Removes `tag` (ignoring case) from every entry in `ids`. Returns how
    /// many entries changed.
    pub fn remove(&mut self, ids: &[EntryId], tag: &str) -> Result<usize, TagError> {
        // Normalize too, so " Beach " finds "beach"; an invalid tag can't be
        // on anything, so it simply matches nothing.
        let Ok(tag) = normalize_tag(tag) else {
            return Ok(0);
        };
        let key = tag_key(&tag);
        let mut changed = 0;
        for id in ids {
            if let Some(tags) = self.by_id.get_mut(id) {
                let before = tags.len();
                tags.retain(|t| tag_key(t) != key);
                if tags.len() != before {
                    changed += 1;
                }
                if tags.is_empty() {
                    self.by_id.remove(id);
                }
            }
        }
        if changed > 0 {
            if let Some((_, n)) = self.counts.get_mut(&key) {
                *n = n.saturating_sub(changed);
                if *n == 0 {
                    self.counts.remove(&key);
                }
            }
            self.dirty = true;
        }
        Ok(changed)
    }

    /// Renames a tag everywhere. Renaming to a tag that already exists merges
    /// the two. Changing only the case ("beach" -> "Beach") is allowed.
    /// Returns how many entries changed.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<usize, TagError> {
        let from_key = normalize_tag(from)
            .map(|t| tag_key(&t))
            .map_err(TagError::BadTag)?;
        let to = normalize_tag(to).map_err(TagError::BadTag)?;
        let to_key = tag_key(&to);
        if self.existing_form(&from_key).is_none() {
            return Err(TagError::UnknownTag(from.trim().to_owned()));
        }
        // Merging into an existing tag keeps that tag's spelling, unless it
        // IS the same tag (a case change), which takes the new spelling.
        let form = match self.existing_form(&to_key) {
            Some(existing) if to_key != from_key => existing,
            _ => to,
        };
        let mut changed = 0;
        let mut added_to = 0usize;
        for tags in self.by_id.values_mut() {
            if tags.iter().any(|t| tag_key(t) == from_key) {
                let had_to = to_key != from_key && tags.iter().any(|t| tag_key(t) == to_key);
                if to_key != from_key && !had_to {
                    added_to += 1;
                }
                tags.retain(|t| tag_key(t) != from_key && tag_key(t) != to_key);
                tags.push(form.clone());
                tags.sort_by_key(|t| tag_key(t));
                changed += 1;
            }
        }
        if changed > 0 {
            if from_key == to_key {
                if let Some((disp, _)) = self.counts.get_mut(&from_key) {
                    *disp = form;
                }
            } else {
                self.counts.remove(&from_key);
                if added_to > 0 {
                    self.counts.entry(to_key).or_insert_with(|| (form, 0)).1 += added_to;
                }
            }
            self.dirty = true;
        }
        Ok(changed)
    }

    /// Deletes a tag from every entry (the entries themselves stay).
    /// Returns how many entries changed.
    pub fn delete(&mut self, tag: &str) -> Result<usize, TagError> {
        let ids: Vec<EntryId> = self.by_id.keys().copied().collect();
        let changed = self.remove(&ids, tag)?;
        if changed == 0 {
            return Err(TagError::UnknownTag(tag.trim().to_owned()));
        }
        Ok(changed)
    }

    /// Entries that carry `tag` (ignoring case).
    pub fn ids_with(&self, tag: &str) -> BTreeSet<EntryId> {
        let Ok(tag) = normalize_tag(tag) else {
            return BTreeSet::new();
        };
        let key = tag_key(&tag);
        self.by_id
            .iter()
            .filter(|(_, tags)| tags.iter().any(|t| tag_key(t) == key))
            .map(|(id, _)| *id)
            .collect()
    }

    /// After a move/rename/copy (`ops::Outcome::done`): tags follow the item.
    ///
    /// * rename/move (same id): nothing to do;
    /// * copy: new id gets a copy of the tags, the original keeps its own;
    /// * id change without copy: new id gets the tags, the old id loses them.
    pub fn carry_over(&mut self, done: &[(EntryId, EntryId, String, String)], copy: bool) {
        for (old, new, _, _) in done {
            if old == new {
                continue;
            }
            let tags = if copy {
                let Some(existing) = self.by_id.get(old).cloned() else {
                    continue;
                };
                inc_tag_counts(&mut self.counts, &existing);
                Some(existing)
            } else {
                self.by_id.remove(old)
            };
            if let Some(tags) = tags {
                if let Some(prev) = self.by_id.insert(*new, tags) {
                    dec_tag_counts(&mut self.counts, &prev);
                }
                self.dirty = true;
            }
        }
    }

    /// Forgets tags of entries for which `exists` says no (deleted entries,
    /// "Replace" victims). Returns how many were forgotten.
    pub fn prune(&mut self, exists: impl Fn(&EntryId) -> bool) -> usize {
        let before = self.by_id.len();
        let counts = &mut self.counts;
        self.by_id.retain(|id, tags| {
            let keep = exists(id);
            if !keep {
                dec_tag_counts(counts, tags);
            }
            keep
        });
        let gone = before - self.by_id.len();
        self.dirty |= gone > 0;
        gone
    }

    // ---- Encryption -----------------------------------------------------------

    /// The tags table as stored inside a container index (no padding).
    pub(crate) fn encode_plain(&self) -> Result<Vec<u8>, TagError> {
        Ok((*self.encode()?).clone())
    }

    /// Reads a container-index tags table (no padding; leftover bytes are
    /// refused). Unknown entry ids are dropped: they cannot be rebuilt
    /// later, but they must not make the vault unreadable.
    pub(crate) fn decode_plain(bytes: &[u8]) -> Result<Tags, TagError> {
        decode_body(bytes)
    }

    /// The plaintext (see the module docs), before padding.
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, TagError> {
        // The distinct tags, numbered in sorted order.
        let dictionary: Vec<(String, usize)> = self.recount().into_values().collect();
        if dictionary.len() > MAX_DISTINCT_TAGS {
            return Err(TagError::TooManyTags);
        }
        let numbers: BTreeMap<String, u16> = dictionary
            .iter()
            .enumerate()
            .map(|(n, (t, _))| (tag_key(t), n as u16))
            .collect();
        let mut out = Zeroizing::new(Vec::new());
        out.extend_from_slice(&(dictionary.len() as u32).to_le_bytes());
        for (tag, _) in &dictionary {
            out.push(tag.len() as u8); // <= MAX_TAG_BYTES (192)
            out.extend_from_slice(tag.as_bytes());
        }
        let tagged: Vec<_> = self.by_id.iter().filter(|(_, t)| !t.is_empty()).collect();
        if tagged.len() > MAX_TAGGED_ENTRIES {
            return Err(TagError::Invalid("too many tagged items"));
        }
        out.extend_from_slice(&(tagged.len() as u32).to_le_bytes());
        for (id, tags) in tagged {
            if tags.len() > MAX_TAGS_PER_ENTRY {
                return Err(TagError::TooManyOnEntry);
            }
            let mut idx = tags
                .iter()
                .map(|t| {
                    numbers
                        .get(&tag_key(t))
                        .copied()
                        .ok_or(TagError::Invalid("a tag is missing from the table"))
                })
                .collect::<Result<Vec<u16>, TagError>>()?;
            idx.sort_unstable();
            idx.dedup();
            out.extend_from_slice(id);
            out.push(idx.len() as u8);
            for i in idx {
                out.extend_from_slice(&i.to_le_bytes());
            }
        }
        Ok(out)
    }
}

/// The strict parser for a stored tags table.
fn decode_body(plain: &[u8]) -> Result<Tags, TagError> {
    let mut pos = 0usize;
    let mut take = |n: usize| -> Result<&[u8], TagError> {
        let end = pos
            .checked_add(n)
            .filter(|&e| e <= plain.len())
            .ok_or(TagError::Invalid("truncated"))?;
        let s = &plain[pos..end];
        pos = end;
        Ok(s)
    };
    let tag_count = u32::from_le_bytes(
        // `take` already guarantees the length, so this cannot fail; the
        // map_err keeps the (unreachable) failure a proper error, not a panic.
        take(4)?
            .try_into()
            .map_err(|_| TagError::Invalid("truncated"))?,
    ) as usize;
    if tag_count > MAX_DISTINCT_TAGS {
        return Err(TagError::Invalid("too many tags"));
    }
    let mut dictionary = Vec::with_capacity(tag_count);
    let mut keys = BTreeSet::new();
    for _ in 0..tag_count {
        let len = usize::from(take(1)?[0]);
        let text = std::str::from_utf8(take(len)?).map_err(|_| TagError::Invalid("not UTF-8"))?;
        // Stored tags must already be in normalized form: a file that
        // smuggles in a bidi override is refused, not "fixed".
        if normalize_tag(text).as_deref() != Ok(text) {
            return Err(TagError::Invalid("tag not allowed"));
        }
        if !keys.insert(tag_key(text)) {
            return Err(TagError::Invalid("repeated tag"));
        }
        dictionary.push(text.to_owned());
    }
    let entry_count = u32::from_le_bytes(
        take(4)?
            .try_into()
            .map_err(|_| TagError::Invalid("truncated"))?,
    ) as usize;
    if entry_count > MAX_TAGGED_ENTRIES {
        return Err(TagError::Invalid("too many items"));
    }
    let mut by_id = BTreeMap::new();
    let mut last_id: Option<EntryId> = None;
    // Which dictionary tags some entry uses. Our writer never lists an
    // unused tag, so one in the file means it wasn't written by us.
    let mut used_counts = vec![0usize; dictionary.len()];
    for _ in 0..entry_count {
        let id: EntryId = take(ID_LEN)?
            .try_into()
            .map_err(|_| TagError::Invalid("truncated"))?;
        if last_id.is_some_and(|last| id <= last) {
            return Err(TagError::Invalid("items out of order"));
        }
        last_id = Some(id);
        let n = usize::from(take(1)?[0]);
        if n == 0 || n > MAX_TAGS_PER_ENTRY {
            return Err(TagError::Invalid("bad tag count"));
        }
        let mut tags = Vec::with_capacity(n);
        let mut last: Option<u16> = None;
        for _ in 0..n {
            let i = u16::from_le_bytes(
                take(2)?
                    .try_into()
                    .map_err(|_| TagError::Invalid("truncated"))?,
            );
            if last.is_some_and(|l| i <= l) {
                return Err(TagError::Invalid("tags out of order"));
            }
            last = Some(i);
            let tag = dictionary
                .get(usize::from(i))
                .ok_or(TagError::Invalid("unknown tag number"))?;
            used_counts[usize::from(i)] += 1;
            tags.push(tag.clone());
        }
        tags.sort_by_key(|t| tag_key(t));
        by_id.insert(id, tags);
    }
    if used_counts.contains(&0) {
        return Err(TagError::Invalid("unused tag"));
    }
    if pos != plain.len() {
        return Err(TagError::Invalid("trailing data"));
    }
    let counts = dictionary
        .into_iter()
        .zip(used_counts)
        .map(|(tag, n)| (tag_key(&tag), (tag, n)))
        .collect();
    Ok(Tags {
        by_id,
        counts,
        dirty: false,
    })
}

#[cfg(test)]
mod tests;
