use crate::testkit::{IsoBuilder, ROOT};
use crate::*;
use std::io::{Read, Seek, SeekFrom};

fn open(bytes: &[u8]) -> Result<DiscImage, DiscError> {
    inspect(&mut MemSource(bytes), &DiscLimits::default())
}

fn path(img: &DiscImage, i: usize) -> String {
    img.path_segments(i).join("/")
}

fn find(img: &DiscImage, p: &str) -> usize {
    (0..img.entries.len())
        .find(|&i| path(img, i) == p)
        .unwrap_or_else(|| panic!("{p} not in {:?}", paths(img)))
}

fn paths(img: &DiscImage) -> Vec<String> {
    let mut v: Vec<String> = (1..img.entries.len()).map(|i| path(img, i)).collect();
    v.sort();
    v
}

fn read_all(bytes: &[u8], entry: &DiscEntry) -> Vec<u8> {
    let mut r = MemberReader::new(MemSource(bytes), entry).unwrap();
    let mut out = Vec::new();
    r.read_to_end(&mut out).unwrap();
    out
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

#[test]
fn plain_iso9660_tree_and_contents() {
    let mut b = IsoBuilder::new("plain");
    b.file("README.TXT", b"hello disc");
    b.file("DOCS/GUIDE.PDF", &pattern(5000, 1));
    b.file("DOCS/DEEP/EMPTY", b"");
    b.dir("EMPTYDIR");
    let iso = b.build();
    let img = open(&iso.bytes).unwrap();

    assert_eq!(img.tree, Tree::Iso9660);
    assert_eq!(img.volume.volume_id, "PLAIN");
    assert_eq!(img.volume.publisher_id, "PYXIS TESTKIT");
    assert_eq!(img.volume.created, Some(1_767_323_045));
    assert!(img.flavors.joliet.is_none() && !img.flavors.rock_ridge);
    assert_eq!(
        paths(&img),
        [
            "DOCS",
            "DOCS/DEEP",
            "DOCS/DEEP/EMPTY",
            "DOCS/GUIDE.PDF",
            "EMPTYDIR",
            "README.TXT"
        ]
    );
    assert_eq!(img.skipped, Skipped::default());
    let readme = &img.entries[find(&img, "README.TXT")];
    assert_eq!(readme.size, 10);
    assert_eq!(readme.modified, Some(1_767_323_045));
    assert_eq!(read_all(&iso.bytes, readme), b"hello disc");
    let guide = &img.entries[find(&img, "DOCS/GUIDE.PDF")];
    assert_eq!(read_all(&iso.bytes, guide), pattern(5000, 1));
    let empty = &img.entries[find(&img, "DOCS/DEEP/EMPTY")];
    assert_eq!(read_all(&iso.bytes, empty), b"");
    assert_eq!(img.claimed_bytes, 5010);
    let docs = find(&img, "DOCS");
    assert_eq!(img.children(docs).count(), 2);
    assert_eq!(img.entries[docs].kind, EntryKind::Dir);
}

#[test]
fn joliet_names_win_over_plain_names() {
    let mut b = IsoBuilder::new("Ferien 2026");
    b.joliet = true;
    b.file("Fotos/Strand am Meer.jpg", &pattern(3000, 2));
    b.file("Über/naïve 文件.txt", b"unicode");
    let iso = b.build();
    let img = open(&iso.bytes).unwrap();
    assert_eq!(img.tree, Tree::Joliet);
    assert_eq!(img.flavors.joliet, Some(3));
    assert_eq!(img.volume.volume_id, "Ferien 2026");
    assert_eq!(
        paths(&img),
        [
            "Fotos",
            "Fotos/Strand am Meer.jpg",
            "Über",
            "Über/naïve 文件.txt"
        ]
    );
    let e = &img.entries[find(&img, "Über/naïve 文件.txt")];
    assert_eq!(read_all(&iso.bytes, e), b"unicode");
}

#[test]
fn rock_ridge_names_links_devices_and_continuations() {
    for in_ce in [false, true] {
        let mut b = IsoBuilder::new("rr");
        b.rock_ridge = true;
        b.joliet = true;
        b.rr_in_continuation = in_ce;
        let long = "a very long Rock Ridge name ".repeat(12) + ".txt";
        b.file(&format!("src/{long}"), b"long");
        b.file("src/MixedCase.rs", b"fn main() {}");
        let src = b.dir("src");
        b.add_symlink(src, "link", "../etc/passwd");
        b.add_device(ROOT, "sda");
        let iso = b.build();
        let img = open(&iso.bytes).unwrap();
        assert_eq!(img.tree, Tree::RockRidge, "in_ce={in_ce}");
        assert!(img.flavors.rock_ridge && img.flavors.joliet.is_some());
        assert_eq!(
            paths(&img),
            [
                "src".to_owned(),
                "src/MixedCase.rs".to_owned(),
                format!("src/{long}")
            ]
        );
        assert_eq!(img.skipped.symlinks, 1);
        assert_eq!(img.skipped.special, 1);
        let e = &img.entries[find(&img, &format!("src/{long}"))];
        assert_eq!(read_all(&iso.bytes, e), b"long");
    }
}

#[test]
fn rock_ridge_relocated_directories_appear_in_place() {
    let mut b = IsoBuilder::new("deep");
    b.rock_ridge = true;
    let deep = b.dir("a/b/c/d/e/f/g/h/i");
    b.file("a/b/c/d/e/f/g/h/i/j/leaf.txt", b"leaf");
    b.relocate(deep);
    let iso = b.build();
    let img = open(&iso.bytes).unwrap();
    let leaf = find(&img, "a/b/c/d/e/f/g/h/i/j/leaf.txt");
    assert_eq!(read_all(&iso.bytes, &img.entries[leaf]), b"leaf");
    // `rr_moved` stays (hidden, and empty: its child is listed in place).
    let moved = find(&img, "rr_moved");
    assert!(img.entries[moved].hidden);
    assert_eq!(img.children(moved).count(), 0);
    assert_eq!(img.skipped, Skipped::default());
}

#[test]
fn multi_extent_files_read_and_seek_across_extents() {
    let mut b = IsoBuilder::new("multi");
    b.extent_chunk = Some(4096);
    let data = pattern(4096 * 3 + 777, 3);
    b.file("BIG.BIN", &data);
    b.file("SMALL.BIN", b"x");
    let iso = b.build();
    let img = open(&iso.bytes).unwrap();
    let big = &img.entries[find(&img, "BIG.BIN")];
    assert_eq!(big.extents.len(), 4);
    assert_eq!(big.size, data.len() as u64);
    assert_eq!(read_all(&iso.bytes, big), data);

    let mut r = MemberReader::new(MemSource(&iso.bytes[..]), big).unwrap();
    for at in [
        0u64, 1, 2047, 2048, 4095, 4096, 8191, 12_288, 13_000, 13_064,
    ] {
        r.seek(SeekFrom::Start(at)).unwrap();
        let mut got = vec![0u8; 100];
        let n = r.read(&mut got).unwrap();
        let want = &data[at as usize..(at as usize + 100).min(data.len())];
        assert!(n > 0 || want.is_empty());
        assert_eq!(&got[..n], &want[..n], "at {at}");
    }
    assert_eq!(r.seek(SeekFrom::End(-1)).unwrap(), data.len() as u64 - 1);
    assert!(r.seek(SeekFrom::Current(-(data.len() as i64))).is_err());
    r.seek(SeekFrom::Start(u64::MAX)).unwrap();
    assert_eq!(r.read(&mut [0u8; 8]).unwrap(), 0);
}

#[test]
fn el_torito_catalog_is_described() {
    let mut b = IsoBuilder::new("boot");
    b.el_torito = true;
    b.file("BOOT.CAT", b"");
    let iso = b.build();
    let img = open(&iso.bytes).unwrap();
    let et = img.flavors.el_torito.unwrap();
    assert!(et.catalog_valid);
    assert_eq!(et.entries.len(), 2);
    assert_eq!(et.entries[0].platform_name(), "x86 BIOS");
    assert_eq!(et.entries[1].platform_name(), "UEFI");
    assert!(et.entries.iter().all(|e| e.bootable && e.sector_count == 4));
}

#[test]
fn hidden_flag_is_kept() {
    let mut b = IsoBuilder::new("hidden");
    let f = b.file("SECRET.TXT", b"s");
    b.hide(f);
    let iso = b.build();
    let img = open(&iso.bytes).unwrap();
    assert!(img.entries[find(&img, "SECRET.TXT")].hidden);
}

#[test]
fn garbage_and_udf_only_images_are_refused() {
    assert!(matches!(open(&[]), Err(DiscError::NotADisc)));
    assert!(matches!(open(&[0u8; 40 * 2048]), Err(DiscError::NotADisc)));
    let mut udf = vec![0u8; 40 * 2048];
    for (i, id) in [b"BEA01", b"NSR02", b"TEA01"].iter().enumerate() {
        let o = (16 + i) * 2048;
        udf[o + 1..o + 6].copy_from_slice(*id);
    }
    assert!(matches!(open(&udf), Err(DiscError::UdfOnly)));

    let mut b = IsoBuilder::new("bs");
    b.file("A", b"a");
    let mut iso = b.build().bytes;
    iso[16 * 2048 + 128..16 * 2048 + 130].copy_from_slice(&512u16.to_le_bytes());
    assert!(matches!(
        open(&iso),
        Err(DiscError::UnsupportedBlockSize(512))
    ));
}

/// Offsets of a record's extent and length fields.
const EXTENT: usize = 2;
const LENGTH: usize = 10;

fn put32(img: &mut [u8], at: usize, v: u32) {
    img[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn directory_loops_are_cut() {
    let mut b = IsoBuilder::new("loop");
    b.file("A/B/FILE", b"f");
    let mut iso = b.build();
    // Point directory B (the 4th record of A: `.`, `..`, B) back at the root.
    let root_lba = iso.dir_lbas[0];
    let img = open(&iso.bytes).unwrap();
    assert_eq!(paths(&img), ["A", "A/B", "A/B/FILE"]);
    let b_record = iso
        .records
        .iter()
        .copied()
        .find(|&r| iso.bytes[r + 32] == 1 && iso.bytes[r + 33] == b'B')
        .unwrap();
    put32(&mut iso.bytes, b_record + EXTENT, root_lba);
    let img = open(&iso.bytes).unwrap();
    assert_eq!(paths(&img), ["A"]);
    assert_eq!(img.skipped.loops, 1);
}

#[test]
fn out_of_range_extents_and_lying_lengths_are_skipped() {
    let mut b = IsoBuilder::new("range");
    b.file("GOOD", b"good");
    b.file("BAD", b"bad");
    let mut iso = b.build();
    let sectors = (iso.bytes.len() / 2048) as u32;
    let bad = iso
        .records
        .iter()
        .copied()
        .find(|&r| &iso.bytes[r + 33..r + 36] == b"BAD")
        .unwrap();
    for (field, value) in [(EXTENT, sectors), (EXTENT, u32::MAX), (LENGTH, u32::MAX)] {
        let mut bytes = iso.bytes.clone();
        put32(&mut bytes, bad + field, value);
        let img = open(&bytes).unwrap();
        assert_eq!(paths(&img), ["GOOD"]);
        assert_eq!(img.skipped.out_of_range, 1);
    }
    // A root directory that claims to be 4 GiB is refused at the image end.
    let pvd_root = 16 * 2048 + 156;
    put32(&mut iso.bytes, pvd_root + LENGTH, u32::MAX);
    let img = open(&iso.bytes).unwrap();
    assert_eq!(img.entries.len(), 1);
    assert_eq!(img.skipped.out_of_range, 1);
}

#[test]
fn limits_refuse_entry_floods_deep_trees_and_extent_bombs() {
    let mut b = IsoBuilder::new("many");
    for i in 0..50 {
        b.file(&format!("F{i}"), b"x");
    }
    let iso = b.build();
    let small = DiscLimits {
        max_entries: 20,
        ..DiscLimits::default()
    };
    assert!(matches!(
        inspect(&mut MemSource(&iso.bytes[..]), &small),
        Err(DiscError::TooManyEntries)
    ));
    let tiny_meta = DiscLimits {
        max_metadata_bytes: 2048,
        ..DiscLimits::default()
    };
    assert!(matches!(
        inspect(&mut MemSource(&iso.bytes[..]), &tiny_meta),
        Err(DiscError::TooMuchMetadata)
    ));

    let mut b = IsoBuilder::new("deep");
    b.file(
        &(0..40)
            .map(|i| format!("D{i}"))
            .collect::<Vec<_>>()
            .join("/"),
        b"x",
    );
    let img = open(&b.build().bytes).unwrap();
    assert_eq!(
        img.entries.iter().map(|e| e.depth).max(),
        Some(MAX_DISC_DEPTH)
    );
    assert_eq!(img.skipped.too_deep, 1);

    // 50 files that all claim one 1 MiB extent: far more than the image.
    let mut b = IsoBuilder::new("bomb");
    let data = pattern(1 << 20, 4);
    b.file("REAL", &data);
    for i in 0..50 {
        b.file(&format!("C{i}"), b"x");
    }
    let mut iso = b.build();
    let real = iso
        .records
        .iter()
        .copied()
        .find(|&r| &iso.bytes[r + 33..r + 37] == b"REAL")
        .unwrap();
    let (lba, len) = (
        u32::from_le_bytes(iso.bytes[real + 2..real + 6].try_into().unwrap()),
        u32::from_le_bytes(iso.bytes[real + 10..real + 14].try_into().unwrap()),
    );
    for &r in &iso.records {
        if iso.bytes[r + 33] == b'C' {
            put32(&mut iso.bytes, r + EXTENT, lba);
            put32(&mut iso.bytes, r + LENGTH, len);
        }
    }
    let strict = DiscLimits {
        claim_slack_bytes: 0,
        ..DiscLimits::default()
    };
    assert!(matches!(
        inspect(&mut MemSource(&iso.bytes[..]), &strict),
        Err(DiscError::ClaimsTooMuchData)
    ));
    // Hard links within the ratio are fine.
    assert!(open(&iso.bytes).is_ok());
}

#[test]
fn broken_multi_extent_chains_are_skipped() {
    let mut b = IsoBuilder::new("chain");
    b.extent_chunk = Some(2048);
    b.file("BIG", &pattern(6000, 5));
    b.file("NEXT", b"next");
    let mut iso = b.build();
    // Give the second part of BIG another name: the chain breaks.
    let parts: Vec<usize> = iso
        .records
        .iter()
        .copied()
        .filter(|&r| &iso.bytes[r + 33..r + 36] == b"BIG")
        .collect();
    assert_eq!(parts.len(), 3);
    iso.bytes[parts[1] + 33] = b'X';
    let img = open(&iso.bytes).unwrap();
    assert!(img.skipped.malformed >= 1);
    assert!(paths(&img).contains(&"NEXT".to_owned()));
    for i in 1..img.entries.len() {
        let e = &img.entries[i];
        if e.kind == EntryKind::File {
            assert_eq!(read_all(&iso.bytes, e).len() as u64, e.size);
        }
    }
}

#[test]
fn member_reader_rejects_foreign_extents_and_zisofs() {
    let mut b = IsoBuilder::new("r");
    b.file("A", b"abc");
    let iso = b.build();
    let img = open(&iso.bytes).unwrap();
    let mut e = img.entries[find(&img, "A")].clone();
    assert!(MemberReader::new(MemSource(&iso.bytes[..2048 * 17]), &e).is_err());
    e.zisofs = true;
    assert!(matches!(
        MemberReader::new(MemSource(&iso.bytes[..]), &e),
        Err(DiscError::Unsupported(_))
    ));
    assert!(MemberReader::new(MemSource(&iso.bytes[..]), &img.entries[0]).is_err());
}
