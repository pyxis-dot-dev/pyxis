#!/usr/bin/env bash
# Run semgrep/pyxis-os.yaml against an explicit file list under a root tree.
#
# Semgrep scans only git-tracked files when given directories inside a git repo,
# so we collect every target file explicitly with `find` and pass `--no-git-ignore`.
# Used by `.githooks/pre-commit` (on the exported staged index) and
# `.github/workflows/ci.yml` (on the checked-out commit).
#
# Usage: scripts/semgrep-pyxis-os.sh [ROOT_DIR] [CONFIG_PATH]
set -euo pipefail

root="${1:-.}"
if [ ! -d "$root" ]; then
    echo "error: scan root directory does not exist: $root" >&2
    exit 2
fi
root=$(CDPATH= cd -- "$root" && pwd)

config="${2:-$root/semgrep/pyxis-os.yaml}"
if [ ! -f "$config" ]; then
    echo "error: Semgrep config not found: $config" >&2
    exit 2
fi
config_dir=$(CDPATH= cd -- "$(dirname -- "$config")" && pwd)
config="$config_dir/$(basename -- "$config")"

cd "$root"

files=()
if [ -d pyxis-sysd ]; then
    while IFS= read -r -d '' f; do
        files+=("$f")
    done < <(find pyxis-sysd \
        -path pyxis-sysd/target -prune -o \
        -type f -name '*.rs' -print0 | LC_ALL=C sort -z)
fi

if [ -d systemd ]; then
    while IFS= read -r -d '' f; do
        files+=("$f")
    done < <(find systemd -type f \( \
        -name '*.service' -o \
        -name '*.mount' -o \
        -name '*.socket' -o \
        -path '*.service.d/*.conf' -o \
        -path '*.socket.d/*.conf' -o \
        -path '*.mount.d/*.conf' \
    \) -print0 | LC_ALL=C sort -z)
fi

if [ -d mkosi ]; then
    while IFS= read -r -d '' f; do
        files+=("$f")
    done < <(find mkosi \
        \( -path mkosi/pyxisos-gate-tools -o -path mkosi/image -o -path mkosi/initrd \) -prune -o \
        -type f \( \
            -name 'mkosi.conf' -o \
            -name 'mkosi.postinst' -o \
            -name '*.service' -o \
            -name '*.mount' -o \
            -name '*.socket' -o \
            -path '*.service.d/*.conf' -o \
            -path '*.socket.d/*.conf' -o \
            -path '*.mount.d/*.conf' -o \
            -path '*/mkosi.extra/etc/systemd/system/*' \
        \) -print0 | LC_ALL=C sort -z)
fi

if [ "${#files[@]}" -eq 0 ]; then
    echo "error: no pyxisOS target files found under $root" >&2
    exit 2
fi

# Clear git hook variables so semgrep never inspects a parent repo's GIT_DIR or
# GIT_INDEX_FILE when scanning an exported staging directory.
exec env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_COMMON_DIR -u GIT_PREFIX \
    semgrep scan \
    --config "$config" \
    --error \
    --strict \
    --metrics=off \
    --no-git-ignore \
    -- "${files[@]}"
