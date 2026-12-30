# Why there is a copy of `hayro-syntax` here

This is `hayro-syntax` 0.10.0 from crates.io (MIT or Apache-2.0, see the license files), without its
examples. The root `Cargo.toml` puts it in place of the published crate (`[patch.crates-io]`).

**What is different:** a limit on how much one PDF stream may unpack to, and on how many pixels a
picture in a PDF may have (`src/filter/limits.rs`, used in `src/filter/` and `src/object/stream.rs`).
The published crate has none and no setting for it, so a PDF of 1 KB could take all the memory of the
device, just by being in a folder that is shown. A check before the crate is called does not help:
the streams can be encrypted, or packed several times.

**When `hayro` is updated:** copy the new `hayro-syntax`, and put the limits in again. Look for new
places that unpack something. `pdf::tests::a_small_pdf_cannot_take_much_memory` in `pyxis-service`
fails if a limit is missing. If the published crate gets limits of its own, remove this copy.

**Security advisories:** `cargo audit` does not look at a crate that is not from crates.io. Look for
advisories on `hayro-syntax` by hand when you update.
