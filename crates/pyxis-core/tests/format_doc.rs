//! Keeps docs/FORMAT.md honest: the sizes, offsets and labels it states are
//! checked here against the code. If this test fails after a code change,
//! update the document (or the code).

use pyxis_core::container;
use pyxis_core::store;
use pyxis_core::vault::{self, Algorithm};

const DOC: &str = include_str!("../../../docs/FORMAT.md");

#[test]
fn trash_names_match_the_document() {
    assert_eq!(container::TRASH_FOLDER, ".pyxis-trash");
    assert!(DOC.contains("`.pyxis-trash/<time>-<id>/<old name>`"));
    assert!(container::is_trashed(
        ".pyxis-trash/1767225600000-0a1b2c3d/a/b.jpg"
    ));
}

#[test]
fn header_layout_matches_the_document() {
    assert_eq!(vault::HEADER_LEN, 175);
    assert!(DOC.contains("175 bytes"));
    assert!(DOC.contains("PYXH"));
    assert_eq!(vault::HEADER_VERSION, 3);
    assert!(DOC.contains("header version = `3`"));
    assert_eq!(vault::FIXED_LEN, 34);
    assert!(DOC.contains("**Fixed part** (34 bytes)"));
    assert_eq!(vault::PASSWORD_SLOT_LEN, 101);
    assert!(DOC.contains("Password slot body (101 bytes)"));
    assert_eq!(vault::RECOVERY_SLOT_LEN, 88);
    assert!(DOC.contains("Recovery key slot body (type `2`, 88 bytes"));
    assert_eq!(vault::EXT_REQUIRE_KEYFILE, 0x8001);
    assert!(DOC.contains("`0x8001` (`EXT_REQUIRE_KEYFILE`"));
    assert_eq!(vault::MAX_HEADER_LEN, 16 * 1024);
    assert!(DOC.contains("larger than **16 KiB**"));
    assert_eq!(vault::MAX_SLOTS, 8);
    assert!(DOC.contains("at most **8** key slots"));
    assert_eq!(
        (
            vault::SLOT_PASSWORD,
            vault::SLOT_RECOVERY,
            vault::SLOT_MLKEM
        ),
        (1, 2, 3)
    );
    assert_eq!(vault::EXT_CRITICAL, 0x8000);
    assert_eq!(store::HEADER_FILE, "vault.pxh");
    assert!(DOC.contains("vault.pxh"));
}

#[test]
fn every_label_in_the_code_is_documented() {
    let sources = [
        include_str!("../src/cipher.rs"),
        include_str!("../src/vault.rs"),
        include_str!("../src/chunked.rs"),
        include_str!("../src/single_file.rs"),
        include_str!("../src/tags.rs"),
        include_str!("../src/thumbs.rs"),
        include_str!("../src/container.rs"),
        include_str!("../src/container/compact.rs"),
        include_str!("../src/container/grow.rs"),
        include_str!("../src/container/merge/rule.rs"),
        include_str!("../src/container/mutate.rs"),
        include_str!("../src/container/recover.rs"),
        include_str!("../src/container/rekey.rs"),
        include_str!("../src/container/stamps.rs"),
        include_str!("../src/quick.rs"),
        include_str!("../src/recovery.rs"),
        include_str!("../src/repair.rs"),
    ];
    let mut labels = 0;
    for src in sources {
        for prefix in ["pyxis/"] {
            for part in src.split(&format!("b\"{prefix}")).skip(1) {
                let label = format!("{prefix}{}", &part[..part.find('"').unwrap()]);
                assert!(DOC.contains(&label), "FORMAT.md doesn't mention {label}");
                labels += 1;
            }
        }
    }
    assert!(
        labels >= 10,
        "expected container-page, header-mac, recovery-slot, keyfile-kek, recovery-checksum, single-file, quick-unlock, subkey, merge-entry, and merge-stamp labels"
    );
}

/// The domain-separation labels are part of the on-disk format: changing any
/// byte would make existing vaults and files unreadable. Pin them exactly.
#[test]
fn domain_separation_labels_are_byte_identical() {
    let all = [
        include_str!("../src/vault.rs"),
        include_str!("../src/cipher.rs"),
        include_str!("../src/single_file.rs"),
        include_str!("../src/container.rs"),
        include_str!("../src/container/merge/rule.rs"),
        include_str!("../src/quick.rs"),
        include_str!("../src/recovery.rs"),
        include_str!("../src/repair.rs"),
    ]
    .concat();
    for label in [
        "b\"pyxis/v1/entry-subkey/aes-256-gcm\"",
        "b\"pyxis/v1/single-file\"",
        "b\"pyxis/v1/container-page\"",
        "b\"pyxis/v1/quick-unlock\"",
        "b\"pyxis/v1/header-mac\"",
        "b\"pyxis/v1/recovery-slot\"",
        "b\"pyxis/v1/keyfile-kek\"",
        "b\"pyxis/v1/recovery-checksum\"",
        // Two devices that merge must arrive at the same ids.
        "b\"pyxis/v1/merge-entry\"",
        "b\"pyxis/v1/merge-stamp\"",
    ] {
        assert!(all.contains(label), "label changed or missing: {label}");
    }
}

#[test]
fn single_file_layout_matches_the_document() {
    use pyxis_core::single_file::{self, PREFIX_LEN};
    assert_eq!(PREFIX_LEN, 34);
    assert!(DOC.contains("Prefix length: **34 bytes**"));
    assert_eq!(single_file::MAGIC, b"PXSF");
    assert_eq!(single_file::FORMAT_VERSION, 1);
    assert_eq!(single_file::LEGACY_FALLBACK_MAX, 256 * 1024 * 1024);
    assert!(DOC.contains("at most 256 MiB"));

    // Strength::Low (19 MiB, 2 passes): the minimum the public encrypt
    // accepts. Costs ~15 ms once; this still checks the layout, not
    // Argon2 strength.
    let kdf = pyxis_core::kdf::Strength::Low.params();
    let data = vec![7u8; 70_000]; // two chunks
    let mut out = Vec::new();
    let pw = b"format doc password";
    single_file::encrypt(pw, Algorithm::Aes256Gcm, kdf, &mut &data[..], &mut out).unwrap();
    let u32_at = |i: usize| u32::from_le_bytes(out[i..i + 4].try_into().unwrap());
    assert_eq!(&out[0..4], b"PXSF");
    assert_eq!((out[4], out[5]), (1, 2), "version 1, algorithm 2");
    assert_eq!(
        (u32_at(6), u32_at(10), u32_at(14)),
        (19 * 1024, 2, 1),
        "prefix pins the exact Low settings"
    );
    // offset 34: the chunked stream
    assert_eq!(&out[34..38], b"PXCK");
    assert_eq!(out[38], 2);
    assert_eq!(u32_at(39), 65536);
    // 34 + 25 + data + 16 per chunk (no name in single files)
    assert_eq!(out.len(), 34 + 25 + 70_000 + 2 * 16);
    let mut back = Vec::new();
    single_file::decrypt(pw, &mut &out[..], &mut back).unwrap();
    assert_eq!(back, data);
}

#[test]
fn container_rekey_file_names_match_the_document() {
    assert_eq!(container::PENDING_HEADER, "vault.pxh.rekey");
    assert_eq!(container::PENDING_CONTAINER, "vault.pxc.rekey");
    assert_eq!(container::OLD_HEADER, "vault.pxh.old");
    assert_eq!(container::OLD_CONTAINER, "vault.pxc.old");
    assert_eq!(container::COMMIT_MARKER, "vault.rekey-commit");
    assert!(DOC.contains("`vault.pxh.rekey`"));
    assert!(DOC.contains("`vault.pxc.rekey`"));
    assert!(DOC.contains("`vault.rekey-commit`"));
    assert!(DOC.contains("cannot replace an existing file"));
}

#[test]
fn quick_unlock_section_matches_the_code() {
    use pyxis_core::quick::{
        self, ENROLLMENT_LEN, KEYSTORE_IV_LEN, KEYSTORE_SEALED_LEN, KeyLevel, QUICK_LEN,
        QuickBinding, QuickBlob,
    };
    assert!(DOC.contains("## 8. Quick unlock (Android): `quick.gvq` and `quick.gvs` (optional)"));
    assert!(DOC.contains("the master key, wrapped twice (187 bytes)"));
    assert_eq!(QUICK_LEN, 187);
    assert_eq!(quick::QUICK_FILE, "quick.gvq");
    assert_eq!(quick::QUICK_STATE_FILE, "quick.gvs");
    assert_eq!(
        (ENROLLMENT_LEN, KEYSTORE_IV_LEN, KEYSTORE_SEALED_LEN),
        (16, 12, 48)
    );
    assert!(DOC.contains("`\"pyxis/v1/quick-unlock\"` ‖ bytes 0..55"));
    assert!(DOC.contains("| 139 | 48 |"));
    let key = vault::VaultKey::new(Algorithm::Aes256Gcm, zeroize::Zeroizing::new([5u8; 32]));
    let header = b"not really a header";
    let binding = QuickBinding {
        algorithm: Algorithm::Aes256Gcm,
        enrollment: [7u8; 16],
        header_hash: quick::header_hash(header),
        level: KeyLevel::StrongBox,
    };
    let quk = [9u8; 32];
    let blob = QuickBlob::seal(&key, binding, &quk, [1u8; 12], [2u8; 48]).unwrap();
    let bytes = blob.to_bytes();
    assert_eq!(bytes.len(), 187);
    assert_eq!(&bytes[0..4], b"PXQU");
    assert_eq!((bytes[4], bytes[5]), (1, Algorithm::Aes256Gcm.id()));
    assert_eq!(&bytes[6..22], &[7u8; 16]);
    assert_eq!(&bytes[22..54], &quick::header_hash(header));
    assert_eq!(bytes[54], 2);
    assert_eq!(&bytes[55..67], &[1u8; 12]);
    assert_eq!(&bytes[67..115], &[2u8; 48]);
    let mut aad = b"pyxis/v1/quick-unlock".to_vec();
    aad.extend_from_slice(&bytes[..55]);
    assert_eq!(binding.aad(), aad);
}

#[test]
fn pack_layout_matches_the_document() {
    use container::{Container, MAX_PACK_PAGE_SIZE, PACK_PAGE_SIZE, PACKS_DIR, ROOTS_DIR};
    assert_eq!(vault::EXT_LAYOUT, 0x8002);
    assert!(DOC.contains("`0x8002` (critical, length `2`): the vault has the pack layout"));
    assert_eq!((PACKS_DIR, ROOTS_DIR), ("packs", "roots"));
    assert_eq!(MAX_PACK_PAGE_SIZE, 256 * 1024);
    assert!(DOC.contains("The page size is at most 256 KiB"));
    assert_eq!(PACK_PAGE_SIZE, 64 * 1024);
    assert!(DOC.contains("New vaults have 64 KiB"));

    let dir = std::env::temp_dir().join(format!("pyxis_format_packs_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let create = |hide_used| {
        let made = Container::create_packs_for_tests(
            &dir,
            b"format doc password",
            Algorithm::DEFAULT,
            4096,
            hide_used,
        );
        let (_header, _key, lock, mut vault) = made.unwrap();
        vault.add(&lock, "a.txt", b"some text").unwrap();
        let mut packs = Vec::new();
        let mut roots = 0;
        for file in container::pack_files(&dir).unwrap() {
            let name = file.path.file_stem().unwrap().to_str().unwrap();
            let is_hex = |c: char| matches!(c, '0'..='9' | 'a'..='f');
            assert!(name.len() == 32 && name.chars().all(is_hex));
            if file.path.starts_with(PACKS_DIR) {
                assert_eq!(file.path.extension().unwrap(), "pxp");
                packs.push(file.bytes / 4096);
            } else {
                assert!(file.path.starts_with(ROOTS_DIR));
                assert_eq!(file.path.extension().unwrap(), "pxr");
                assert_eq!(file.bytes, 4096);
                roots += 1;
            }
        }
        assert!(!dir.join(store::CONTAINER_FILE).exists());
        let header = std::fs::read(dir.join(store::HEADER_FILE)).unwrap();
        let record = [2, 0x80, 2, 0, 0, 0, 1, hide_used.into()];
        let value = header.windows(record.len()).any(|b| b == record);
        assert!(value, "type, length and value of the extension");
        assert_eq!(u32::from_le_bytes(header[30..34].try_into().unwrap()), 8);
        drop((vault, lock));
        std::fs::remove_dir_all(&dir).unwrap();
        (packs, roots)
    };
    let (packs, roots) = create(false);
    // An empty vault, and the file. The first index stays as a retired pack
    // only once another device may have seen it.
    assert!(packs.iter().all(|pages| *pages == 16) && packs.len() <= 2);
    assert!((1..=2).contains(&roots));
    // Padded to the first step: 8 units of 16 pages.
    let (packs, _) = create(true);
    assert_eq!(packs, vec![16; 8]);
}

/// Reads the repair file as the document describes it.
#[test]
fn repair_data_matches_the_document() {
    use container::Container;
    use pyxis_core::repair::{self, Look, REPAIR_FILE};
    use sha2::{Digest, Sha256};
    assert_eq!(REPAIR_FILE, "vault.pxr");
    let dir = std::env::temp_dir().join(format!("pyxis_format_repair_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    const PAGE: usize = 4096;
    let (header, _, lock, mut vault) = Container::create_for_tests(
        &dir,
        b"format doc password",
        Algorithm::DEFAULT,
        PAGE as u32,
        900,
    )
    .unwrap();
    vault.add(&lock, "a.txt", b"some text").unwrap();
    drop(vault);
    repair::update(&dir, &lock, &header, Look::Everything, &mut |_, _| true).unwrap();
    let vault = std::fs::read(dir.join(store::CONTAINER_FILE)).unwrap();
    let file = std::fs::read(dir.join(REPAIR_FILE)).unwrap();
    let header = header.to_bytes();

    let number = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap()) as usize;
    let pages = vault.len() / PAGE;
    assert_eq!((&file[..5], file[7]), (&b"PXRP\x01"[..], 0));
    assert_eq!(number(&[file[5], file[6], 0, 0]), header.len());
    assert_eq!(number(&file[24..28]), PAGE);
    assert_eq!(number(&file[28..32]), pages);
    let mut sha = Sha256::new_with_prefix(b"pyxis/repair/head");
    sha.update(&file[..32]);
    sha.update(&file[64..32768]);
    assert_eq!(file[32..64], *sha.finalize());
    assert_eq!(file[64..][..header.len()], header);

    let double = |b: u8| (b << 1) ^ if b >= 128 { 0x1D } else { 0 };
    let blocks = PAGE / 1024;
    let mut at = 32768;
    for start in (0..pages).step_by(768) {
        let n = (pages - start).min(768);
        let s = n.div_ceil(48);
        for k in 0..s {
            let stripe: Vec<usize> = (start + k..start + n).step_by(s).collect();
            let d = stripe.len();
            assert!(d <= 48);
            let rest = &file[at + 32..][..16 * d + 16 * blocks * (d + 3)];
            let mut sha = Sha256::new_with_prefix(b"pyxis/repair/stripe");
            sha.update(&file[8..24]);
            for number in [start + k, s, d] {
                sha.update((number as u32).to_le_bytes());
            }
            sha.update(rest);
            assert_eq!(file[at..at + 32], *sha.finalize());
            let parity_at = at + 32 + rest.len();
            let mut parity = vec![[0u8; 3]; PAGE];
            for (i, page) in stripe.iter().enumerate().rev() {
                let page = &vault[page * PAGE..][..PAGE];
                assert_eq!(rest[16 * i..][..16], page[..16]);
                for (block, bytes) in page.chunks(1024).enumerate() {
                    let hash = &rest[16 * d + 16 * (blocks * i + block)..][..16];
                    assert_eq!(*hash, Sha256::digest(bytes)[..16]);
                }
                for ([p, q, r], byte) in parity.iter_mut().zip(page) {
                    (*p, *q, *r) = (*p ^ byte, double(*q) ^ byte, double(double(*r)) ^ byte);
                }
            }
            for row in 0..3 {
                let wanted: Vec<u8> = parity.iter().map(|bytes| bytes[row]).collect();
                assert!(file[parity_at + row * PAGE..][..PAGE] == wanted);
            }
            at = parity_at + 3 * PAGE;
        }
    }
    assert_eq!(at, file.len());
    std::fs::remove_dir_all(&dir).unwrap();
}
