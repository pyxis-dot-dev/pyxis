#!/usr/bin/env bash
# Build the pyxisOS disk image with the real kiosk stack inside it (S1.1/S1.2).
#
# 1. Build pyxis-sysd (release, locked dependencies).
# 2. Get the Flutter UI bundle: PYXIS_UI_BUNDLE=<dir>, else `flutter build
#    linux --release`, else fail (unless --without-ui).
# 3. Stage both into build/pyxisos-root/, which mkosi.conf copies into the image
#    through ExtraTrees=. A plain `mkosi build` without this script fails,
#    because the staging tree does not exist: an image without the stack is
#    never built by accident.
# 4. Run mkosi.
#
# Usage: scripts/build-image.sh [--without-ui] [--force] [-- <extra mkosi args>]
#   --without-ui  build a sysd-only development image (the QEMU gate then needs
#                 --allow-missing-ui). Never ship such an image.
#   --force       pass --force to mkosi (rebuild even if an image exists).
# Environment: PYXIS_UI_BUNDLE=<Flutter bundle dir>, FLUTTER=<flutter binary,
#   default: flutter on PATH>, PYXIS_MKOSI_WORKSPACE=<dir
#   on a disk with room for the full root tree, outside the repo: mkosi refuses
#   a workspace inside its BuildSources=..>.

set -euo pipefail

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
stage="${repo}/build/pyxisos-root"
with_ui=1
mkosi_args=()

while [ "$#" -gt 0 ]; do
    case "$1" in
        --without-ui) with_ui=0 ;;
        --force) mkosi_args+=(--force) ;;
        --) shift; mkosi_args+=("$@"); break ;;
        *) echo "build-image: unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

log() { printf 'build-image: %s\n' "$*" >&2; }

# Start from an empty staging tree so nothing stale ships.
rm -rf -- "${stage}"
install -d -m 0755 "${stage}/usr/bin"

# ---- 1. pyxis-sysd ---------------------------------------------------------
log "building pyxis-sysd (release)"
cargo build --manifest-path "${repo}/Cargo.toml" --release --locked -p pyxis-sysd
install -m 0755 "${repo}/target/release/pyxis-sysd" "${stage}/usr/bin/pyxis-sysd"

# ---- 2. Flutter UI ---------------------------------------------------------
if [ "${with_ui}" -eq 1 ]; then
    bundle="${PYXIS_UI_BUNDLE:-}"
    if [ -z "${bundle}" ]; then
        flutter="${FLUTTER:-flutter}"
        if ! command -v "${flutter}" >/dev/null 2>&1; then
            log "flutter (${flutter}) is not found and PYXIS_UI_BUNDLE is not set."
            log "Set FLUTTER=<path to flutter/bin/flutter>,"
            log "Set PYXIS_UI_BUNDLE=<path to build/linux/x64/release/bundle>,"
            log "or pass --without-ui for a sysd-only development image."
            exit 1
        fi
        log "building the Flutter UI (release)"
        (cd -- "${repo}/app" && "${flutter}" build linux --release)
        bundle="${repo}/app/build/linux/x64/release/bundle"
    fi
    if [ ! -x "${bundle}/pyxis" ] || [ ! -d "${bundle}/lib" ] || [ ! -d "${bundle}/data" ]; then
        log "${bundle} is not a Flutter Linux bundle (needs pyxis, lib/, data/)"
        exit 1
    fi
    install -d -m 0755 "${stage}/opt/pyxis"
    # Copy contents, not ownership: mkosi maps everything to root in the image.
    cp -R --no-preserve=ownership -- "${bundle}/." "${stage}/opt/pyxis/"
    chmod -R u=rwX,go=rX -- "${stage}/opt/pyxis"
    chmod 0755 -- "${stage}/opt/pyxis/pyxis"
else
    log "WARNING: --without-ui: development image without /opt/pyxis (never ship it)"
fi

# ---- 3. image --------------------------------------------------------------
# PYXIS_MKOSI_WORKSPACE moves mkosi's workspace (which also backs the
# sandbox's /var/tmp, where systemd-repart copies the whole root tree to size
# the EROFS partition) off a small root disk.
if [ -n "${PYXIS_MKOSI_WORKSPACE:-}" ]; then
    install -d -m 0700 "${PYXIS_MKOSI_WORKSPACE}"
    mkosi_args=(--workspace-directory "${PYXIS_MKOSI_WORKSPACE}" "${mkosi_args[@]}")
fi
log "running mkosi"
cd -- "${repo}/mkosi"
mkosi "${mkosi_args[@]}" build
