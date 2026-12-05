## Summary

<!-- Describe what this PR changes and why. Link any related issue (`Fixes #...`). -->

## Checklist

- [ ] Read [CONTRIBUTING.md](https://github.com/pyxis-dot-dev/pyxis/blob/main/CONTRIBUTING.md) and kept changes focused and well-commented (explaining *why*).
- [ ] Ran local checks (`./test.sh --quick` or full `./test.sh`) with zero warnings:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
  - `node --test crates/pyxis-app/ui-test/*.test.mjs`
- [ ] No `unsafe` code added.
- [ ] No real passwords, keys, or personal files included in code, tests, or fixtures.
- [ ] If cryptographic code, header/container layout, or HKDF labels changed:
  - Updated [docs/FORMAT.md](https://github.com/pyxis-dot-dev/pyxis/blob/main/docs/FORMAT.md) (and [docs/THREAT_MODEL.md](https://github.com/pyxis-dot-dev/pyxis/blob/main/docs/THREAT_MODEL.md) if threat assumptions changed).
  - Verified `cargo test -p pyxis-core --test format_doc` passes and added tamper/round-trip tests for both algorithms.
  - Did **not** regenerate existing compatibility fixtures under `crates/pyxis-core/tests/fixtures/`.
