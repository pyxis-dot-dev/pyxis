//! Tests for tags.rs: normalization, the in-memory rules and the stored table.

use super::*;

fn id(n: u8) -> EntryId {
    [n; ID_LEN]
}

#[test]
fn normalization_rules() {
    assert_eq!(normalize_tag("  Beach   Day  ").unwrap(), "Beach Day");
    // e + combining acute -> the single "é" (NFC).
    assert_eq!(normalize_tag("cafe\u{301}").unwrap(), "caf\u{e9}");
    assert_eq!(
        normalize_tag("\u{1F3D6}\u{FE0F}").unwrap(),
        "\u{1F3D6}\u{FE0F}"
    );
    assert_eq!(normalize_tag("   "), Err(TagProblem::Empty));
    assert_eq!(normalize_tag(""), Err(TagProblem::Empty));
    assert_eq!(normalize_tag("a\tb"), Err(TagProblem::Control));
    assert_eq!(normalize_tag("a\nb"), Err(TagProblem::Control));
    assert_eq!(normalize_tag("a\u{7}"), Err(TagProblem::Control));
    for bidi in ['\u{202E}', '\u{2066}', '\u{200F}', '\u{061C}'] {
        assert_eq!(
            normalize_tag(&format!("evil{bidi}x")),
            Err(TagProblem::Bidi)
        );
    }
    for inv in ['\u{200B}', '\u{FEFF}', '\u{00AD}', '\u{2060}', '\u{E0041}'] {
        assert_eq!(
            normalize_tag(&format!("a{inv}b")),
            Err(TagProblem::Invisible)
        );
    }
    let max = "x".repeat(MAX_TAG_CHARS);
    assert_eq!(normalize_tag(&max).unwrap(), max);
    assert_eq!(normalize_tag(&format!("{max}x")), Err(TagProblem::TooLong));
    // 48 four-byte characters still fit (192 bytes).
    let emoji = "\u{1F600}".repeat(MAX_TAG_CHARS);
    assert_eq!(normalize_tag(&emoji).unwrap(), emoji);
    assert_eq!(tag_key("BEACH"), tag_key("beach"));
    assert_eq!(tag_key("\u{c9}t\u{c9}"), tag_key("\u{e9}t\u{e9}"));
}

#[test]
fn add_remove_are_case_insensitive_and_keep_one_spelling() {
    let mut t = Tags::new();
    assert_eq!(t.add(&[id(1), id(2)], "Beach").unwrap(), 2);
    // Same tag, other case: nothing new, and the spelling is reused.
    assert_eq!(t.add(&[id(1)], "BEACH").unwrap(), 0);
    assert_eq!(t.add(&[id(3)], "beach").unwrap(), 1);
    assert_eq!(t.get(&id(3)), ["Beach"]);
    t.add(&[id(1)], "2025").unwrap();
    assert_eq!(t.get(&id(1)), ["2025", "Beach"]);
    assert!(t.has(&id(1), "bEaCh"));
    assert_eq!(t.all(), [("2025".to_owned(), 1), ("Beach".to_owned(), 3)]);
    assert_eq!(t.ids_with(" beach "), BTreeSet::from([id(1), id(2), id(3)]));

    assert_eq!(t.remove(&[id(1), id(9)], "beach").unwrap(), 1);
    assert_eq!(t.get(&id(1)), ["2025"]);
    assert_eq!(t.remove(&[id(1)], "2025").unwrap(), 1);
    assert!(t.get(&id(1)).is_empty());
    // Invalid input matches nothing (and is not an error).
    assert_eq!(t.remove(&[id(2)], "a\u{202E}").unwrap(), 0);
    assert!(matches!(
        t.add(&[id(2)], "a\u{200B}"),
        Err(TagError::BadTag(TagProblem::Invisible))
    ));
}

#[test]
fn limits_per_entry_are_all_or_nothing() {
    let mut t = Tags::new();
    for n in 0..MAX_TAGS_PER_ENTRY {
        t.add(&[id(1)], &format!("t{n}")).unwrap();
    }
    assert!(matches!(
        t.add(&[id(2), id(1)], "one more"),
        Err(TagError::TooManyOnEntry)
    ));
    // id(2) did not get it either: the refusal changed nothing.
    assert!(t.get(&id(2)).is_empty());
    // Re-adding an existing tag to a full entry is fine (no change).
    assert_eq!(t.add(&[id(1)], "T0").unwrap(), 0);
}

#[test]
fn rename_merges_and_changes_case_and_delete_is_global() {
    let mut t = Tags::new();
    t.add(&[id(1), id(2)], "beach").unwrap();
    t.add(&[id(2), id(3)], "sea").unwrap();
    // Case-only rename takes the new spelling.
    assert_eq!(t.rename("BEACH", "Beach").unwrap(), 2);
    assert_eq!(t.get(&id(1)), ["Beach"]);
    // Merge "sea" into "Beach": id(2) ends with ONE "Beach".
    assert_eq!(t.rename("sea", "beach").unwrap(), 2);
    assert_eq!(t.get(&id(2)), ["Beach"]);
    assert_eq!(t.get(&id(3)), ["Beach"]);
    assert_eq!(t.all(), [("Beach".to_owned(), 3)]);
    assert!(matches!(
        t.rename("nope", "x"),
        Err(TagError::UnknownTag(_))
    ));
    assert!(matches!(
        t.rename("Beach", " "),
        Err(TagError::BadTag(TagProblem::Empty))
    ));
    assert_eq!(t.delete("beach").unwrap(), 3);
    assert!(t.all().is_empty());
    assert!(matches!(t.delete("beach"), Err(TagError::UnknownTag(_))));
}

#[test]
fn carry_over_and_prune() {
    let mut t = Tags::new();
    t.add(&[id(1), id(2)], "a").unwrap();
    // Copy 1 -> 10: both keep it. Id change 2 -> 20 without copy: tags move.
    t.carry_over(&[(id(1), id(10), "x".into(), "y".into())], true);
    t.carry_over(&[(id(2), id(20), "x".into(), "y".into())], false);
    t.carry_over(&[(id(1), id(1), "x".into(), "z".into())], false);
    assert_eq!(t.get(&id(1)), ["a"]);
    assert_eq!(t.get(&id(10)), ["a"]);
    assert!(t.get(&id(2)).is_empty());
    assert_eq!(t.get(&id(20)), ["a"]);
    assert_eq!(t.prune(|i| *i != id(10)), 1);
    assert!(t.get(&id(10)).is_empty());
}

#[test]
fn table_round_trip_and_trailing_data_is_refused() {
    let mut tags = Tags::new();
    tags.add(&[id(1), id(2)], "beach").unwrap();
    tags.add(&[id(2)], "Mum").unwrap();
    let plain = tags.encode_plain().unwrap();
    let back = Tags::decode_plain(&plain).unwrap();
    assert_eq!(back.get(&id(2)), tags.get(&id(2)));
    assert_eq!(back.all(), tags.all());
    let mut longer = plain.clone();
    longer.push(0);
    assert!(Tags::decode_plain(&longer).is_err());
    assert!(Tags::decode_plain(&plain[..plain.len() - 1]).is_err());

    // Structured invalid encodings: wrong version, zero tags on entry, too many
    // tags on entry, and invalid UTF-8 tag bytes.
    let mut bad_ver = plain.clone();
    bad_ver[0] = 99;
    assert!(Tags::decode_plain(&bad_ver).is_err());

    let mut zero_tags = vec![1u8]; // version = 1
    zero_tags.extend_from_slice(&1u32.to_le_bytes()); // 1 entry
    zero_tags.extend_from_slice(&id(1));
    zero_tags.extend_from_slice(&0u16.to_le_bytes()); // 0 tags -> invalid
    assert!(Tags::decode_plain(&zero_tags).is_err());

    let mut too_many = vec![1u8];
    too_many.extend_from_slice(&1u32.to_le_bytes());
    too_many.extend_from_slice(&id(1));
    too_many.extend_from_slice(&((MAX_TAGS_PER_ENTRY + 1) as u16).to_le_bytes());
    assert!(Tags::decode_plain(&too_many).is_err());

    let mut bad_utf8 = vec![1u8];
    bad_utf8.extend_from_slice(&1u32.to_le_bytes());
    bad_utf8.extend_from_slice(&id(1));
    bad_utf8.extend_from_slice(&1u16.to_le_bytes());
    bad_utf8.extend_from_slice(&2u16.to_le_bytes());
    bad_utf8.extend_from_slice(&[0xFF, 0xFE]);
    assert!(Tags::decode_plain(&bad_utf8).is_err());
}

#[test]
fn running_counts_always_match_a_fresh_recount() {
    // A small seeded random walk over every operation that changes tags.
    let mut seed: u64 = 0x5eed_2026;
    let mut next = |n: u64| {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) % n
    };
    let names = [
        "beach", "BEACH", "Trip", "trip", "2026", "Fav", "sunset", "x",
    ];
    let mut t = Tags::new();
    for step in 0..2000 {
        let pick = |r: u64| names[r as usize % names.len()];
        let ids: Vec<EntryId> = (0..1 + next(5)).map(|_| id(next(12) as u8)).collect();
        match next(8) {
            0 | 1 => {
                let _ = t.add(&ids, pick(next(8)));
            }
            2 => {
                let _ = t.remove(&ids, pick(next(8)));
            }
            3 => {
                let _ = t.rename(pick(next(8)), pick(next(8)));
            }
            4 => {
                let _ = t.delete(pick(next(8)));
            }
            5 => {
                let pairs: Vec<_> = (0..1 + next(3))
                    .map(|_| {
                        (
                            id(next(12) as u8),
                            id(next(12) as u8),
                            String::new(),
                            String::new(),
                        )
                    })
                    .collect();
                t.carry_over(&pairs, next(2) == 0);
            }
            6 => {
                let cut = next(12) as u8;
                t.prune(|e| e[0] != cut);
            }
            _ => {
                // Save and load: the stored table must parse and agree.
                let bytes = t.encode_plain().unwrap();
                let back = Tags::decode_plain(&bytes).unwrap();
                assert_eq!(back.all(), t.all(), "step {step}: round trip");
                assert!(back.counts_match_recount(), "step {step}: decoded counts");
                t = back;
            }
        }
        assert!(t.counts_match_recount(), "step {step}: counts drifted");
    }
}
