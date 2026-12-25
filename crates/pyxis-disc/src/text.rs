//! Byte-field readers, name decoding and ISO 9660 dates. Every reader is
//! total: a short slice gives 0 / `None`, never a panic.

pub(crate) fn le16(b: &[u8], at: usize) -> u16 {
    match b.get(at..at.saturating_add(2)) {
        Some(s) => u16::from_le_bytes([s[0], s[1]]),
        None => 0,
    }
}

pub(crate) fn le32(b: &[u8], at: usize) -> u32 {
    match b.get(at..at.saturating_add(4)) {
        Some(s) => u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
        None => 0,
    }
}

pub(crate) fn byte(b: &[u8], at: usize) -> u8 {
    b.get(at).copied().unwrap_or(0)
}

/// Characters replaced in display text (volume labels): controls, BiDi
/// overrides and isolates, zero-width characters and the BOM.
fn is_hostile(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
        )
}

fn trim_label(s: String) -> String {
    let cleaned: String = s
        .trim_end_matches([' ', '\0'])
        .chars()
        .map(|c| if is_hostile(c) { '\u{FFFD}' } else { c })
        .collect();
    cleaned.trim().to_owned()
}

/// A descriptor text field (a-/d-characters; read as Latin-1).
pub(crate) fn label_latin1(b: &[u8]) -> String {
    trim_label(b.iter().map(|&c| char::from(c)).collect())
}

/// A Joliet descriptor text field (UCS-2 / UTF-16 big endian).
pub(crate) fn label_ucs2(b: &[u8]) -> String {
    trim_label(utf16be(b))
}

/// UTF-16 big endian, lossy; an odd trailing byte is dropped.
pub(crate) fn utf16be(b: &[u8]) -> String {
    let units = b.as_chunks::<2>().0.iter().map(|p| u16::from_be_bytes(*p));
    char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect()
}

/// Drops a `;N` version suffix (`README.TXT;1` -> `README.TXT`).
fn strip_version(s: &str) -> &str {
    match s.rfind(';') {
        Some(i) if s[i + 1..].bytes().all(|c| c.is_ascii_digit()) => &s[..i],
        _ => s,
    }
}

/// A plain ISO 9660 file identifier, read as Latin-1. Files lose their
/// version suffix and the bare `.` of an extensionless name.
pub(crate) fn iso_name(id: &[u8], is_dir: bool) -> String {
    let raw: String = id.iter().map(|&c| char::from(c)).collect();
    if is_dir {
        return raw;
    }
    let s = strip_version(&raw);
    s.strip_suffix('.').unwrap_or(s).to_owned()
}

/// A Joliet file identifier.
pub(crate) fn joliet_name(id: &[u8], is_dir: bool) -> String {
    let raw = utf16be(id);
    if is_dir {
        return raw;
    }
    strip_version(&raw).to_owned()
}

/// Days from 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`). Inputs are already range-checked.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn unix_time(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64, gmt_15min: i8) -> Option<i64> {
    let gmt = i64::from(gmt_15min);
    let valid = (1..=12).contains(&mo)
        && (1..=31).contains(&d)
        && (0..=23).contains(&h)
        && (0..=59).contains(&mi)
        && (0..=60).contains(&s)
        && (-48..=52).contains(&gmt);
    if !valid {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    Some(days * 86_400 + h * 3600 + mi * 60 + s - gmt * 15 * 60)
}

/// The 7-byte directory record date.
pub(crate) fn record_date(b: &[u8]) -> Option<i64> {
    if b.len() < 7 || b[..6].iter().all(|&c| c == 0) {
        return None;
    }
    unix_time(
        1900 + i64::from(b[0]),
        i64::from(b[1]),
        i64::from(b[2]),
        i64::from(b[3]),
        i64::from(b[4]),
        i64::from(b[5]),
        b[6] as i8,
    )
}

/// The 17-byte descriptor date: 16 ASCII digits and a GMT offset byte.
pub(crate) fn descriptor_date(b: &[u8]) -> Option<i64> {
    if b.len() < 17 {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let s = std::str::from_utf8(&b[r]).ok()?;
        if !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let year = num(0..4)?;
    if year == 0 {
        return None;
    }
    unix_time(
        year,
        num(4..6)?,
        num(6..8)?,
        num(8..10)?,
        num(10..12)?,
        num(12..14)?,
        b[16] as i8,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_lose_versions_and_bare_dots() {
        assert_eq!(iso_name(b"README.TXT;1", false), "README.TXT");
        assert_eq!(iso_name(b"MAKEFILE.;1", false), "MAKEFILE");
        assert_eq!(iso_name(b"A;B", false), "A;B");
        assert_eq!(iso_name(b"DIR.X", true), "DIR.X");
        let j: Vec<u8> = "Über.txt;1"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        assert_eq!(joliet_name(&j, false), "Über.txt");
        assert_eq!(utf16be(&[0xD8, 0x00, 0x00]), "\u{FFFD}");
    }

    #[test]
    fn labels_are_trimmed_and_defanged() {
        assert_eq!(label_latin1(b"MY_DISC   \0\0"), "MY_DISC");
        assert_eq!(label_latin1(b"A\x1bB"), "A\u{FFFD}B");
    }

    #[test]
    fn dates_convert_and_reject_garbage() {
        // 2026-01-02 03:04:05 UTC.
        assert_eq!(record_date(&[126, 1, 2, 3, 4, 5, 0]), Some(1_767_323_045));
        // Same instant written at GMT+1 (4 x 15 min).
        assert_eq!(record_date(&[126, 1, 2, 4, 4, 5, 4]), Some(1_767_323_045));
        assert_eq!(record_date(&[126, 13, 2, 3, 4, 5, 0]), None);
        assert_eq!(record_date(&[0; 7]), None);
        assert_eq!(descriptor_date(b"2026010203040500\0"), Some(1_767_323_045));
        assert_eq!(descriptor_date(b"0000000000000000\0"), None);
        assert_eq!(descriptor_date(b"20x6010203040500\0"), None);
        assert_eq!(le32(&[1, 2], 0), 0);
        assert_eq!(le16(&[1, 2, 3], 2), 0);
    }
}
