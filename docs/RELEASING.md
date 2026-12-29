# Releasing Pyxis: the short version

Merging a PR **never** releases anything. A release starts only when you push a `vX.Y.Z` tag, and
even then it stops at a **draft** you have to publish yourself.

## When to release

Release when `main` has something users should get, and it is in a good state:

- **Right away:** a security fix, or a bug that loses data or blocks people. Patch release.
- **When it feels worth it:** a handful of fixes or a new feature. No need to release every merge;
  let them pile up.
- **Not yet:** CI is red on `main`, a half-finished feature is merged, or you haven't run the QEMU
  gate on this code.

Which number (AGENTS.md section 9): fixes only, `0.1.2` → `0.1.3`; new features, `0.1.x` →
`0.2.0`; `1.0.0` is your call.

## The commands

```bash
git switch main && git pull --ff-only

scripts/release.sh status            # what changed since the last release?

# 1. Bump the version (on a branch, through a PR like any change)
git switch -c chore/release-0.1.3
scripts/release.sh bump 0.1.3
git commit -am "chore(release): bump version to 0.1.3"
git push -u origin chore/release-0.1.3       # open the PR, wait for CI, merge

# 2. Gate pyxisOS on the merged main (keys stay on your machine)
git switch main && git pull --ff-only
PYXIS_SB_KEY=... PYXIS_SB_CERT=... PYXIS_PCR_KEY=... PYXIS_PCR_CERT=... \
  FLUTTER=... scripts/build-image.sh --force
scripts/verify-qemu.py

# 3. Tag it (checks versions, CI and the gate, then pushes the tag)
scripts/release.sh tag
```

Then, on GitHub:

1. **Actions → Release** builds the AppImage, the Windows zip and the APKs for phones and TVs (about 20–30 minutes).
2. **Releases** shows a **draft**. Rewrite the notes for users, download and try the files.
3. Press **Publish**. Published releases are immutable: their files and tag can't change later.

## If something goes wrong

Before publishing, nothing is public. Delete the draft on GitHub, then the tag:

```bash
git push --delete origin v0.1.3 && git tag -d v0.1.3
```

Fix `main`, then run `scripts/release.sh tag` again.

The full details (what the workflow checks, the Android signing secrets) are in
[CONTRIBUTING.md](../CONTRIBUTING.md#publishing-a-release).
