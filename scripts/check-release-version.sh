#!/usr/bin/env bash
# Checks that a release tag matches every version file in the tree.
#
# Usage: scripts/check-release-version.sh v0.1.2
#
# The tag must be vMAJOR.MINOR.PATCH and equal to:
#   - `version` in every workspace crate (crates/pyxis-*/Cargo.toml, pyxis-sysd)
#   - every intra-workspace `pyxis-core = { version = ... }` pin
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

for toml in crates/pyxis-*/Cargo.toml pyxis-sysd/Cargo.toml; do
  got="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$toml" | head -1)"
  [ "$got" = "$want" ] || complain "$toml has version '$got', tag says $want"
  while IFS= read -r pin; do
    [ "$pin" = "$want" ] || complain "$toml pins pyxis-core $pin, tag says $want"
  done < <(sed -n 's/^pyxis-core = { version = "\([^"]*\)".*/\1/p' "$toml")
done

while IFS= read -r line; do
  name="${line% *}"; got="${line#* }"
  [ "$got" = "$want" ] || complain "Cargo.lock has $name $got, tag says $want"
done < <(awk '
  /^name = "pyxis-(mlock|core|cli|service|ffi|sysd)"$/ { gsub(/"/, "", $3); n = $3; next }
  n != "" && /^version = / { gsub(/"/, "", $3); print n, $3; n = "" }
' Cargo.lock)

pub="$(sed -n 's/^version: *\([^+ ]*\).*/\1/p' app/pubspec.yaml | head -1)"
[ "$pub" = "$want" ] || complain "app/pubspec.yaml has version '$pub', tag says $want"
grep -Eq '^version: *[^+ ]+\+[0-9]+ *$' app/pubspec.yaml ||
  complain "app/pubspec.yaml version needs a +N Android build number"

if [ "$bad" -ne 0 ]; then
  echo "check-release-version: bump every version file to $want first (see AGENTS.md section 8)." >&2
  exit 1
fi
echo "check-release-version: all version files say $want"
