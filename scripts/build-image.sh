#!/usr/bin/env bash
# Build the pyxisOS disk image with the real kiosk stack inside it (S1.1/S1.2).
#
# 1. Build pyxis-sysd (release, locked dependencies).
# 2. Get the Flutter UI bundle: PYXIS_UI_BUNDLE=<dir>, else `flutter build
#    linux --release --dart-define=PYXIS_OS=true` into build/pyxisos-ui/bundle
#    (the desktop bundle in app/build/ is left as it was), else fail (unless
#    --without-ui).
# 3. Stage both into build/pyxisos-root/, which mkosi.conf copies into the image
#    through ExtraTrees=. A plain `mkosi build` without this script fails,
#    because the staging tree does not exist: an image without the stack is
#    never built by accident.
# 4. Secure Boot (C2, LAW-04.1): stage the Microsoft-signed shim and MokManager
#    (a pinned Fedora build, checked against fixed SHA-256 sums) and the
#    pyxisOS certificate for MOK enrollment; mkosi signs the UKI with the key.
# 5. Run mkosi.
#
# Usage: scripts/build-image.sh [--without-ui] [--unsigned] [--force]
#                               [-- <extra mkosi args>]
#   --without-ui  build a sysd-only development image (the QEMU gate then needs
#                 --allow-missing-ui). Never ship such an image.
#   --unsigned    development image without Secure Boot signing or shim: boots
#                 only on PCs with Secure Boot off. Never ship such an image.
#   --force       pass --force to mkosi (rebuild even if an image exists).
# Environment: PYXIS_UI_BUNDLE=<Flutter bundle dir>, FLUTTER=<flutter binary,
#   default: flutter on PATH; a PYXIS_UI_BUNDLE must be built with
#   --dart-define=PYXIS_OS=true>, PYXIS_MKOSI_WORKSPACE=<dir
#   on a disk with room for the full root tree, outside the repo: mkosi refuses
#   a workspace inside its BuildSources (systemd/)>,
#   PYXIS_SB_KEY=<PEM private key>, PYXIS_SB_CERT=<PEM certificate>: the
#   pyxisOS signing key pair. Both must live outside the repository.
#   PYXIS_PCR_KEY=<PEM private key>, PYXIS_PCR_CERT=<PEM certificate>: the
#   separate PCR-policy signing key pair (C4): signs the expected TPM PCR 11
#   values into the UKI. Outside the repository, and not the Secure Boot key.

set -euo pipefail

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
stage="${repo}/build/pyxisos-root"
with_ui=1
signed=1
mkosi_args=()

# Microsoft-signed shim 16.1 and MokManager from Fedora (Arch has no signed
# shim). Bump all four values together, after checking the new shim's
# signatures (Microsoft UEFI CA 2011 and 2023) and its SBAT level.
SHIM_RPM_URL="https://kojipkgs.fedoraproject.org/packages/shim/16.1/7/x86_64/shim-x64-16.1-7.x86_64.rpm"
SHIM_RPM_SHA256="0a119f3488e5da27ca55c1864ee8e131afa5ecf27689385ba09b805eb00dd608"
SHIMX64_SHA256="351e131d3c4a636704e9cae7d1296baf8a05beca9922cfebbfa48933c9bf1ad3"
MMX64_SHA256="ed4442fa88cccba3a9e6a32d21a8f4c56bf5aab184f1fb9aadde8d3a9d04dc27"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --without-ui) with_ui=0 ;;
        --unsigned) signed=0 ;;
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
            log "Set PYXIS_UI_BUNDLE=<a kiosk bundle, such as build/pyxisos-ui/bundle>,"
            log "or pass --without-ui for a sysd-only development image."
            exit 1
        fi
        # Flutter always writes to app/build/linux/x64/release/bundle, which is
        # also the desktop app's bundle (README, build-appimage.sh). Park the
        # desktop bundle while the kiosk one is built, move the kiosk bundle
        # to build/pyxisos-ui/bundle, and put the desktop bundle back, so a
        # desktop run or AppImage never picks up the kiosk build.
        flutter_out="${repo}/app/build/linux/x64/release/bundle"
        parked="${repo}/build/.desktop-bundle-parked"
        bundle="${repo}/build/pyxisos-ui/bundle"
        unpark_desktop_bundle() {
            if [ -e "${parked}" ]; then
                rm -rf -- "${flutter_out}"
                mv -- "${parked}" "${flutter_out}"
            fi
        }
        # A parked bundle left by a killed run is the desktop one: restore it
        # (whatever sits in its place is a partial kiosk build).
        if [ -e "${parked}" ]; then
            log "restoring the desktop bundle parked by an interrupted run"
            unpark_desktop_bundle
        fi
        if [ -e "${flutter_out}" ]; then
            mv -- "${flutter_out}" "${parked}"
        fi
        trap unpark_desktop_bundle EXIT
        log "building the Flutter UI (release, pyxisOS kiosk)"
        # PYXIS_OS=true: the kiosk build (talks to pyxis-sysd, shows the
        # LAW-04.5 not-verified notice; F5 removes plaintext export there).
        (cd -- "${repo}/app" && "${flutter}" build linux --release --dart-define=PYXIS_OS=true)
        rm -rf -- "${bundle}"
        install -d -m 0755 "$(dirname -- "${bundle}")"
        mv -- "${flutter_out}" "${bundle}"
        unpark_desktop_bundle
        trap - EXIT
        log "kiosk UI bundle: ${bundle}"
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

# ---- 3. Secure Boot ----------------------------------------------------------
check_sha256() { # <file> <expected>
    local got
    got="$(sha256sum -- "$1" | cut -d' ' -f1)"
    if [ "${got}" != "$2" ]; then
        log "checksum mismatch for $1: got ${got}, expected $2"
        return 1
    fi
}

if [ "${signed}" -eq 1 ]; then
    key="${PYXIS_SB_KEY:-}"
    cert="${PYXIS_SB_CERT:-}"
    if [ -z "${key}" ] || [ -z "${cert}" ] || [ ! -r "${key}" ] || [ ! -r "${cert}" ]; then
        log "PYXIS_SB_KEY and PYXIS_SB_CERT must name the readable pyxisOS signing"
        log "key and certificate (PEM), or pass --unsigned for a development image."
        exit 1
    fi
    key="$(realpath -- "${key}")"
    cert="$(realpath -- "${cert}")"
    case "${key}/" in
        "${repo}"/*) log "refusing a signing key inside the repository: ${key}"; exit 1 ;;
    esac
    if [ "$(openssl x509 -in "${cert}" -noout -pubkey | sha256sum)" != \
         "$(openssl pkey -in "${key}" -pubout | sha256sum)" ]; then
        log "PYXIS_SB_CERT does not belong to PYXIS_SB_KEY"
        exit 1
    fi
    log "signing with $(openssl x509 -in "${cert}" -noout -subject)"

    # C4: the signed PCR 11 policy that seals the anti-evil-maid phrase.
    pcr_key="${PYXIS_PCR_KEY:-}"
    pcr_cert="${PYXIS_PCR_CERT:-}"
    if [ -z "${pcr_key}" ] || [ -z "${pcr_cert}" ] || [ ! -r "${pcr_key}" ] || [ ! -r "${pcr_cert}" ]; then
        log "PYXIS_PCR_KEY and PYXIS_PCR_CERT must name the readable PCR-policy signing"
        log "key and certificate (PEM), or pass --unsigned for a development image."
        exit 1
    fi
    pcr_key="$(realpath -- "${pcr_key}")"
    pcr_cert="$(realpath -- "${pcr_cert}")"
    case "${pcr_key}/" in
        "${repo}"/*) log "refusing a PCR signing key inside the repository: ${pcr_key}"; exit 1 ;;
    esac
    pcr_pub="$(openssl pkey -in "${pcr_key}" -pubout | sha256sum)"
    if [ "$(openssl x509 -in "${pcr_cert}" -noout -pubkey | sha256sum)" != "${pcr_pub}" ]; then
        log "PYXIS_PCR_CERT does not belong to PYXIS_PCR_KEY"
        exit 1
    fi
    if [ "${pcr_pub}" = "$(openssl pkey -in "${key}" -pubout | sha256sum)" ]; then
        log "PYXIS_PCR_KEY is the Secure Boot key; C4 needs a separate key"
        exit 1
    fi
    log "PCR policy signed with $(openssl x509 -in "${pcr_cert}" -noout -subject)"

    # Signed shim + MokManager, downloaded once into build/cache and verified
    # on every build.
    cache="${repo}/build/cache"
    rpm="${cache}/$(basename -- "${SHIM_RPM_URL}")"
    install -d -m 0755 "${cache}"
    if [ ! -f "${rpm}" ] || ! check_sha256 "${rpm}" "${SHIM_RPM_SHA256}" 2>/dev/null; then
        log "downloading ${SHIM_RPM_URL}"
        curl -fsSL --proto '=https' --tlsv1.2 -o "${rpm}.part" -- "${SHIM_RPM_URL}"
        mv -f -- "${rpm}.part" "${rpm}"
    fi
    check_sha256 "${rpm}" "${SHIM_RPM_SHA256}"
    shim_tmp="$(mktemp -d)"
    trap 'rm -rf -- "${shim_tmp}"' EXIT
    # Whole tree: the RPM stores shimx64.efi as a hard link to BOOTX64.EFI.
    bsdtar -xf "${rpm}" -C "${shim_tmp}" './usr/lib/efi/shim'
    shim_dir="$(dirname -- "$(find "${shim_tmp}" -name shimx64.efi -print -quit)")"
    check_sha256 "${shim_dir}/shimx64.efi" "${SHIMX64_SHA256}"
    check_sha256 "${shim_dir}/mmx64.efi" "${MMX64_SHA256}"
    # Debian file names: mkosi's ShimBootloader=signed picks these up and
    # installs them as EFI/BOOT/BOOTX64.EFI and EFI/BOOT/mmx64.efi.
    install -D -m 0644 "${shim_dir}/shimx64.efi" "${stage}/usr/lib/shim/shimx64.efi.signed"
    install -D -m 0644 "${shim_dir}/mmx64.efi" "${stage}/usr/lib/shim/mmx64.efi.signed"

    # The public certificate in DER form at the ESP root, where MokManager's
    # "Enroll key from disk" finds it on first boot.
    install -d -m 0755 "${stage}/efi"
    openssl x509 -in "${cert}" -outform DER -out "${stage}/efi/ENROLL-pyxisOS-key.cer"

    mkosi_args=(--secure-boot-key="${key}" --secure-boot-certificate="${cert}"
        --sign-expected-pcr=yes --sign-expected-pcr-key="${pcr_key}"
        --sign-expected-pcr-certificate="${pcr_cert}" "${mkosi_args[@]}")
else
    log "WARNING: --unsigned: no Secure Boot signing and no shim (never ship it)"
    mkosi_args=(--secure-boot=no --shim-bootloader=none --sign-expected-pcr=no "${mkosi_args[@]}")
fi

# ---- 4. image --------------------------------------------------------------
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
