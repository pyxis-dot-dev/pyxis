#!/usr/bin/env bash
# Checks that a release tag matches every version file in the tree.
#
# Usage: scripts/check-release-version.sh v0.1.2
#
# The tag must be vMAJOR.MINOR.PATCH and equal to:
#   - `[workspace.package] version` in root Cargo.toml (inherited by every crate)
#   - any explicit `version` or intra-workspace `pyxis-*` pin in member Cargo.toml files
#   - the workspace packages in Cargo.lock
#   - app/pubspec.yaml `version:` (before the `+N` Android build number)
# Run it before pushing a tag; the Release workflow runs it too.
set -euo pipefail

cd "$(dirname "$0")/.."

tag="${1:-}"
if [[ ! "$tag" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  echo "check-release-version: tag must look like v1.2.3, got '${tag}'" >&2
  exit 2
fi
want="${BASH_REMATCH[1]}"
bad=0

complain() { echo "check-release-version: $*" >&2; bad=1; }

ws_ver="$(awk '
  /^\[workspace\.package\]/ { in_pkg = 1; next }
  /^\[/ { in_pkg = 0 }
  in_pkg && /^version = "/ {
    sub(/^version = "/, ""); sub(/".*/, ""); print; exit
  }
' Cargo.toml)"
[ "$ws_ver" = "$want" ] || complain "Cargo.toml [workspace.package] has version '$ws_ver', tag says $want"

for toml in crates/pyxis-*/Cargo.toml pyxis-sysd/Cargo.toml; do
  if ! grep -Eq '^version\.workspace *= *true *$' "$toml"; then
    got="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$toml" | head -1)"
    [ "$got" = "$want" ] || complain "$toml has version '$got' (expected version.workspace = true or $want)"
  fi
  while IFS= read -r pin; do
    [ "$pin" = "$want" ] || complain "$toml pins a workspace crate to $pin, tag says $want"
  done < <(sed -n 's/^pyxis-[a-z]* = { version = "\([^"]*\)".*/\1/p' "$toml")
done

while IFS= read -r line; do
  name="${line% *}"; got="${line#* }"
  [ "$got" = "$want" ] || complain "Cargo.lock has $name $got, tag says $want"
done < <(awk '
  /^name = "pyxis-(mlock|core|cli|service|ffi|disc|sysd)"$/ { gsub(/"/, "", $3); n = $3; next }
  n != "" && /^version = / { gsub(/"/, "", $3); print n, $3; n = "" }
' Cargo.lock)

pub="$(sed -n 's/^version: *\([^+ ]*\).*/\1/p' app/pubspec.yaml | head -1)"
[ "$pub" = "$want" ] || complain "app/pubspec.yaml has version '$pub', tag says $want"
grep -Eq '^version: *[^+ ]+\+[0-9]+ *$' app/pubspec.yaml ||
  complain "app/pubspec.yaml version needs a +N Android build number"

if [ "$bad" -ne 0 ]; then
  echo "check-release-version: bump every version file to $want first (see AGENTS.md section 9)." >&2
  exit 1
fi
echo "check-release-version: all version files say $want"
