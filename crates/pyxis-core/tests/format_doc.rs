//! Keeps docs/FORMAT.md honest: the sizes, offsets and labels it states are
//! checked here against the code. If this test fails after a code change,
//! update the document (or the code).

use pyxis_core::container;
use pyxis_core::store;
use pyxis_core::vault::{self, Algorithm};

const DOC: &str = include_str!("../../../docs/FORMAT.md");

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
