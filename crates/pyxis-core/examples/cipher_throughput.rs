//! Rough speed comparison of the two vault algorithms.
//!
//! Run it in RELEASE mode (debug builds are many times slower):
//!
//! ```bash
//! cargo run --release -p pyxis-core --example cipher_throughput
//! cargo run --release -p pyxis-core --example cipher_throughput -- 512   # MiB
//! ```
//!
//! It encrypts and decrypts an in-memory buffer through the same chunked
//! code the vault uses (64 KiB chunks), so the numbers include our own
//! overhead (chunking, AAD, per-file key setup), not just the raw cipher.
//! No disk is involved.

use pyxis_core::chunked::{DEFAULT_CHUNK_SIZE, decrypt_stream, encrypt_stream};
use pyxis_core::vault::{Algorithm, VaultKey};
use std::hint::black_box;
use std::io::Cursor;
use std::time::Instant;
use zeroize::Zeroizing;

fn main() {
    let mib: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(256);
    print_cpu_features();
    println!(
        "buffer: {mib} MiB, chunk size: {} KiB, best of 3 runs\n",
        DEFAULT_CHUNK_SIZE / 1024
    );

    let data: Vec<u8> = (0..mib * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let id = [1u8; 16];

    for alg in Algorithm::ALL {
        let key = VaultKey::new(alg, Zeroizing::new([7u8; 32]));
        let mut sealed = Vec::with_capacity(data.len() + data.len() / 1000 + 64);
        let mut opened = Vec::with_capacity(data.len());
        let (mut best_enc, mut best_dec) = (f64::MAX, f64::MAX);
        for _ in 0..3 {
            sealed.clear();
            let t = Instant::now();
            encrypt_stream(
                &key,
                &id,
                &mut Cursor::new(&data),
                &mut sealed,
                DEFAULT_CHUNK_SIZE,
            )
            .unwrap();
            best_enc = best_enc.min(t.elapsed().as_secs_f64());

            opened.clear();
            let t = Instant::now();
            decrypt_stream(&key, &id, &mut Cursor::new(&sealed), &mut opened).unwrap();
            best_dec = best_dec.min(t.elapsed().as_secs_f64());
            assert!(opened == data, "round trip failed");
            black_box(&opened);
        }
        let rate = |secs: f64| mib as f64 / secs;
        println!(
            "{:<20} encrypt {:>7.0} MiB/s   decrypt {:>7.0} MiB/s",
            alg.display_name(),
            rate(best_enc),
            rate(best_dec)
        );
    }

    // For comparison: the bare ciphers, encrypting one 64 KiB buffer in place
    // over and over (no chunking, no allocation, no copying). The gap to the
    // numbers above is our own overhead (buffers, copies, Vec allocations).
    println!("\nraw cipher, in place, 64 KiB messages:");
    raw("XChaCha20-Poly1305", mib, |buf, i| {
        use chacha20poly1305::{AeadInPlace, KeyInit, XChaCha20Poly1305};
        let c = XChaCha20Poly1305::new(&[7u8; 32].into());
        let mut nonce = [0u8; 24];
        nonce[16..].copy_from_slice(&i.to_be_bytes());
        c.encrypt_in_place_detached(&nonce.into(), b"", buf)
            .unwrap();
    });
    raw("AES-256-GCM", mib, |buf, i| {
        use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit};
        let c = Aes256Gcm::new(&[7u8; 32].into());
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&i.to_be_bytes());
        c.encrypt_in_place_detached(&nonce.into(), b"", buf)
            .unwrap();
    });
}

/// Times `seal` over `mib` MiB of 64 KiB messages (best of 3).
fn raw(name: &str, mib: usize, seal: impl Fn(&mut [u8], u64)) {
    let mut buf = vec![0u8; DEFAULT_CHUNK_SIZE as usize];
    let count = (mib * 1024 * 1024 / buf.len()) as u64;
    let mut best = f64::MAX;
    for _ in 0..3 {
        let t = Instant::now();
        for i in 0..count {
            seal(&mut buf, i);
        }
        best = best.min(t.elapsed().as_secs_f64());
    }
    black_box(&buf);
    println!("{name:<20} encrypt {:>7.0} MiB/s", mib as f64 / best);
}

/// The `aes` crate (and `polyval`, for GHASH) check these CPU features at
/// RUNTIME via the `cpufeatures` crate and pick hardware instructions when
/// they're there; otherwise they use constant-time software code. We ask the
/// standard library the same question so the output says which path ran.
fn print_cpu_features() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        println!(
            "CPU: aes={} pclmulqdq={} avx2={} sse2={}",
            std::arch::is_x86_feature_detected!("aes"),
            std::arch::is_x86_feature_detected!("pclmulqdq"),
            std::arch::is_x86_feature_detected!("avx2"),
            std::arch::is_x86_feature_detected!("sse2"),
        );
    }
    #[cfg(target_arch = "aarch64")]
    {
        println!(
            "CPU: aes={} pmull={}",
            std::arch::is_aarch64_feature_detected!("aes"),
            std::arch::is_aarch64_feature_detected!("pmull"),
        );
    }
}
