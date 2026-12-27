#!/usr/bin/env bash
# Release helper. The whole process is in docs/RELEASING.md.
#
#   scripts/release.sh status          what is on main since the last release
#   scripts/release.sh bump 0.1.3      set every version file to 0.1.3 (+1 build number)
#   scripts/release.sh tag             check main is ready, then tag and push vX.Y.Z
#
# Pushing the tag starts .github/workflows/release.yml, which builds the
# downloads and creates a DRAFT GitHub Release. Nothing is published until you
# press Publish on GitHub.
set -euo pipefail

cd "$(dirname "$0")/.."

die() { echo "release: $*" >&2; exit 1; }
say() { echo "release: $*"; }

current_version() {
  awk '
    /^\[workspace\.package\]/ { in_pkg = 1; next }
    /^\[/ { in_pkg = 0 }
    in_pkg && /^version = "/ {
      sub(/^version = "/, ""); sub(/".*/, ""); print; exit
    }
  ' Cargo.toml
}

# Release tags that exist on GitHub, newest version first.
remote_tags() {
  git ls-remote --tags --refs origin 'v*.*.*' | sed 's#.*refs/tags/##' | sort -rV
}

last_tag() {
  remote_tags | head -1
}

tag_on_remote() {
  remote_tags | grep -qx "$1"
}

cmd_status() {
  git fetch -q --tags origin main
  local last ver
  last="$(last_tag)"
  ver="$(current_version)"
  say "version files say $ver; last release tag on GitHub is ${last:-none}"
  if git rev-parse -q --verify "refs/tags/v$ver" >/dev/null && ! tag_on_remote "v$ver"; then
    say "v$ver exists on this machine but was never pushed: run 'scripts/release.sh tag' to push it."
  fi
  if [ -n "$last" ]; then
    local n
    n="$(git rev-list --count "$last"..origin/main)"
    say "$n commit(s) on main since $last:"
    git log --oneline "$last"..origin/main | sed 's/^/    /'
    if [ "v$ver" = "$last" ] && [ "$n" -gt 0 ]; then
      say "main has changes but still says $ver: run 'scripts/release.sh bump X.Y.Z' before releasing."
    fi
  fi
}

cmd_bump() {
  local new="${1:-}"
  [[ "$new" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "usage: scripts/release.sh bump X.Y.Z"
  local old
  old="$(current_version)"
  [ "$new" != "$old" ] || die "already at $new"
  [ -z "$(git status --porcelain --untracked-files=no)" ] ||
    die "commit or stash your changes first"

  awk -v old="$old" -v new="$new" '
    /^\[workspace\.package\]/ { in_pkg = 1 }
    /^\[/ && !/^\[workspace\.package\]/ { in_pkg = 0 }
    in_pkg && $0 == "version = \"" old "\"" { $0 = "version = \"" new "\"" }
    { print }
  ' Cargo.toml > Cargo.toml.tmp && mv Cargo.toml.tmp Cargo.toml
  for toml in crates/pyxis-*/Cargo.toml pyxis-sysd/Cargo.toml; do
    sed -i "s/^version = \"$old\"/version = \"$new\"/; s/\(pyxis-[a-z]* = { version = \)\"$old\"/\1\"$new\"/" "$toml"
  done
  local build
  build="$(sed -n 's/^version: *[^+]*+\([0-9]*\).*/\1/p' app/pubspec.yaml)"
  [ -n "$build" ] || die "app/pubspec.yaml has no +N build number"
  sed -i "s/^version: .*/version: $new+$((build + 1))/" app/pubspec.yaml
  cargo update -w --offline -q

  scripts/check-release-version.sh "v$new"
  say "bumped $old -> $new (Android build $build -> $((build + 1)))."
  say "next: commit on a branch, open a PR, merge it, then run 'scripts/release.sh tag'."
  git status --short
}

cmd_tag() {
  command -v gh >/dev/null || die "gh is required (and 'gh auth login')"
  [ "$(git branch --show-current)" = main ] || die "switch to main first: git switch main"
  [ -z "$(git status --porcelain --untracked-files=no)" ] || die "main has uncommitted changes"
  git fetch -q --tags origin main
  [ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] ||
    die "main is not the same as GitHub: run 'git pull --ff-only' (and push if needed)"

  local ver tag sha
  ver="$(current_version)"
  tag="v$ver"
  sha="$(git rev-parse HEAD)"
  scripts/check-release-version.sh "$tag"
  if tag_on_remote "$tag"; then
    die "$tag is already on GitHub. Bump to a new version first: scripts/release.sh bump X.Y.Z"
  fi
  local reuse=0
  if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
    [ "$(git rev-parse "$tag^{commit}")" = "$sha" ] ||
      die "a local $tag points at another commit; delete it (git tag -d $tag) and retry"
    reuse=1
  fi

  # CI must be green on this exact commit.
  local runs bad
  runs="$(gh run list --commit "$sha" --workflow ci.yml --json status,conclusion \
          --jq '.[] | .status + ":" + (.conclusion // "")')"
  [ -n "$runs" ] || die "no CI run found for $sha; wait for CI on main to start"
  bad="$(grep -v '^completed:success$' <<<"$runs" || true)"
  [ -z "$bad" ] || die "CI on $sha is not green yet ($bad). Wait, or fix main."

  echo
  say "about to release $tag from $(git log --oneline -1)"
  echo "  Before answering yes, AGENTS.md wants the FULL QEMU gate passed on an image"
  echo "  built from this commit (or from one that differs only in .github/, docs, *.md):"
  echo "    scripts/build-image.sh --force && scripts/verify-qemu.py"
  read -r -p "Did the full QEMU gate pass for this code? [y/N] " ok
  [ "$ok" = y ] || [ "$ok" = Y ] || die "stopped; nothing was tagged"

  if [ "$reuse" = 1 ]; then
    say "using the existing local $tag (it was never pushed)"
  else
    git tag -a "$tag" -m "Pyxis $tag"
  fi
  git push origin "$tag"
  say "pushed $tag. The Release workflow is building it (about 20-30 minutes):"
  say "  gh run watch \$(gh run list --workflow release.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
  say "then open the draft, rewrite the notes, try the downloads, and press Publish:"
  say "  https://github.com/$(gh repo view --json nameWithOwner --jq .nameWithOwner)/releases"
}

case "${1:-}" in
  status) cmd_status ;;
  bump) shift; cmd_bump "${1:-}" ;;
  tag) cmd_tag ;;
  *) sed -n '2,10p' "$0"; exit 2 ;;
esac
