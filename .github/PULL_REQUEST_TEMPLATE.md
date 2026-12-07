## Summary

<!-- Describe what this PR changes and why. Link any related issue (`Fixes #...`). -->

## Checklist

- [ ] Read [CONTRIBUTING.md](https://github.com/pyxis-dot-dev/pyxis/blob/main/CONTRIBUTING.md) and kept changes focused and well-commented (explaining *why*).
- [ ] Ran local checks (`./test.sh --quick` or full `./test.sh`) with zero warnings:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
  - `cargo build -p pyxis-ffi`
  - `cd app && flutter analyze`
  - `cd app && PYXIS_FFI_LIB=../target/debug/libpyxis_ffi.so flutter test`
- [ ] No `unsafe` code added outside the narrow `pyxis-ffi` C-ABI/JNI boundary (and any `unsafe` in `pyxis-ffi` has a `// SAFETY:` comment and unit tests).
- [ ] No real passwords, keys, or personal files included in code or tests.
- [ ] If cryptographic code, header/container layout, or HKDF labels changed:
  - Updated [docs/FORMAT.md](https://github.com/pyxis-dot-dev/pyxis/blob/main/docs/FORMAT.md) (and [docs/THREAT_MODEL.md](https://github.com/pyxis-dot-dev/pyxis/blob/main/docs/THREAT_MODEL.md) / [LAWS.md](https://github.com/pyxis-dot-dev/pyxis/blob/main/LAWS.md) if threat assumptions or invariants changed).
  - Verified `cargo test -p pyxis-core --test format_doc` passes and added tamper/round-trip tests for both algorithms.
