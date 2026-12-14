#!/usr/bin/env bash
# Write pyxisOS to a USB stick and add a vault partition in the free space
# (LAW-03.6). Run this on your own computer, never on pyxisOS: pyxisOS never
# partitions or formats a disk.
#
#   sudo scripts/make-stick.sh /dev/sdX
#   sudo scripts/make-stick.sh --fs vfat --vault-size 8G /dev/sdX
#   scripts/make-stick.sh --size 2G --fs vfat --yes stick.raw     (test image)
#
# The pyxisOS partitions are copied byte for byte and checked against the
# image afterwards; only the partition table's backup copy moves to the end
# of the stick. The new partition is an ordinary "Microsoft basic data"
# partition labelled PYXISVAULT, so Windows, macOS and Linux can all read it.
# On pyxisOS it is a removable medium like any other: blocked until you allow
# the stick (LAW-03.7), mounted read-only (LAW-03.3), one vault directory
# writable while unlocked (LAW-03.4). pyxisOS never lists or mounts the
# stick's own system partitions.
set -euo pipefail

VAULT_LABEL=PYXISVAULT
VAULT_NAME=pyxis-vault
# Microsoft basic data: readable on every desktop OS.
VAULT_TYPE=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7
MIN_VAULT_MIB=32
# The partitions every pyxisOS image has (mkosi.repart).
ESP_TYPE=C12A7328-F81F-11D2-BA4B-00A0C93EC93B
ROOT_TYPE=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709
VERITY_TYPE=2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5

usage() {
    cat <<'EOF'
Usage: make-stick.sh [options] TARGET

TARGET is a whole USB disk (e.g. /dev/sdb, everything on it is erased) or a
regular file (a test image; --size required).

Options:
  --image PATH        pyxisOS image (default: mkosi/image.raw)
  --fs exfat|vfat     vault filesystem (default: exfat; vfat limits files
                      to 4 GiB)
  --vault-size SIZE   vault partition size, e.g. 8G (default: all free space)
  --size SIZE         total size of a file TARGET, e.g. 4G
  --yes               do not ask before erasing TARGET
EOF
}

die() {
    printf 'make-stick: %s\n' "$*" >&2
    exit 1
}

image="$(dirname "$0")/../mkosi/image.raw"
fs=exfat
vault_size=""
file_size=""
assume_yes=0
target=""
while [ $# -gt 0 ]; do
    case "$1" in
        --image) image="${2:?--image needs a path}"; shift 2 ;;
        --fs) fs="${2:?--fs needs exfat or vfat}"; shift 2 ;;
        --vault-size) vault_size="${2:?--vault-size needs a size}"; shift 2 ;;
        --size) file_size="${2:?--size needs a size}"; shift 2 ;;
        --yes) assume_yes=1; shift ;;
        -h | --help) usage; exit 0 ;;
        -*) usage >&2; die "unknown option $1" ;;
        *) [ -z "${target}" ] || die "only one TARGET"; target="$1"; shift ;;
    esac
done
[ -n "${target}" ] || { usage >&2; exit 2; }

case "${fs}" in
    exfat) mkfs=(mkfs.exfat -L "${VAULT_LABEL}") ;;
    vfat) mkfs=(mkfs.vfat -F 32 -n "${VAULT_LABEL}") ;;
    *) die "--fs must be exfat or vfat" ;;
esac
for tool in sfdisk "${mkfs[0]}" cmp dd numfmt; do
    command -v "${tool}" >/dev/null || die "${tool} is missing on this computer"
done

to_bytes() { numfmt --from=iec "${1%B}" 2>/dev/null || die "bad size: $1"; }

# ---- the image ---------------------------------------------------------
[ -f "${image}" ] || die "no image at ${image} (build it first)"
image_bytes=$(stat -c %s "${image}")
table="$(sfdisk --dump "${image}")" || die "${image} has no partition table"
for kind in "${ESP_TYPE}" "${ROOT_TYPE}" "${VERITY_TYPE}"; do
    case "${table}" in
        *"type=${kind}"*) ;;
        *) die "${image} is not a pyxisOS image (no ${kind} partition)" ;;
    esac
done
# The image's own partitions, to check they come out unchanged. A partition
# line is "<path><n> : start=..."; the path may be relative, so match on the
# " : " separator (header lines are "key: value", without the space before).
image_parts() { sfdisk --dump "$1" | while read -r line; do
    case "${line}" in *" : "*) printf '%s\n' "${line#* : }" ;; esac
done; }
before="$(image_parts "${image}")"
nparts=$(printf '%s\n' "${before}" | wc -l)
# Never let the checks below compare nothing: every pyxisOS image has an
# ESP, a root and a verity partition.
[ "${nparts}" -ge 3 ] && [ "$(printf '%s\n' "${before}" | grep -c 'start=')" = "${nparts}" ] ||
    die "cannot read the partitions of ${image}"

# ---- the target --------------------------------------------------------
if [ -b "${target}" ]; then
    [ "$(id -u)" = 0 ] || die "writing ${target} needs root (sudo)"
    [ -z "${file_size}" ] || die "--size is only for a file TARGET"
    command -v lsblk >/dev/null || die "lsblk is missing on this computer"
    [ "$(lsblk -dno TYPE "${target}")" = disk ] ||
        die "${target} is not a whole disk (give /dev/sdX, not a partition)"
    tran="$(lsblk -dno TRAN "${target}")"
    rm_flag="$(lsblk -dno RM "${target}" | tr -d ' ')"
    [ "${tran}" = usb ] || [ "${rm_flag}" = 1 ] ||
        die "${target} is not a USB or removable disk; refusing to erase it"
    if lsblk -nro MOUNTPOINTS "${target}" | grep -q .; then
        die "${target} has mounted partitions; unmount them first"
    fi
    root_src="$(findmnt -no SOURCE / 2>/dev/null || true)"
    if [ -n "${root_src}" ] && lsblk -nro PATH "${target}" | grep -qxF "${root_src}"; then
        die "${target} holds this computer's running system"
    fi
    target_bytes=$(lsblk -bdno SIZE "${target}")
    describe="$(lsblk -dno MODEL,SIZE,SERIAL "${target}" | tr -s ' ')"
else
    [ -n "${file_size}" ] || die "${target} is not a block device; for a test image give --size"
    [ ! -e "${target}" ] || [ -f "${target}" ] || die "${target} is neither a disk nor a file"
    target_bytes=$(to_bytes "${file_size}")
    describe="image file, $(numfmt --to=iec "${target_bytes}")B"
fi

min_bytes=$((image_bytes + (MIN_VAULT_MIB + 2) * 1048576))
[ "${target_bytes}" -ge "${min_bytes}" ] ||
    die "${target} is too small: needs at least $(numfmt --to=iec "${min_bytes}")B"
if [ -n "${vault_size}" ]; then
    vault_bytes=$(to_bytes "${vault_size}")
    [ "${vault_bytes}" -ge $((MIN_VAULT_MIB * 1048576)) ] ||
        die "--vault-size must be at least ${MIN_VAULT_MIB}M"
    [ $((image_bytes + vault_bytes + 2 * 1048576)) -le "${target_bytes}" ] ||
        die "--vault-size does not fit on ${target}"
fi

if [ "${assume_yes}" != 1 ]; then
    printf 'This ERASES everything on %s (%s).\n' "${target}" "${describe}"
    printf 'Type the device name again to continue: '
    read -r answer
    [ "${answer}" = "${target}" ] || die "not confirmed; nothing was written"
fi

# ---- write and check the image -----------------------------------------
echo "writing pyxisOS to ${target}"
if [ -b "${target}" ]; then
    dd if="${image}" of="${target}" bs=4M conv=fsync oflag=direct status=progress
else
    rm -f "${target}"
    dd if="${image}" of="${target}" bs=4M conv=fsync status=none
    truncate -s "${target_bytes}" "${target}"
fi
cmp -n "${image_bytes}" "${image}" "${target}" ||
    die "${target} does not read back as the image; do not use this stick"

# ---- partition table: backup header to the end, vault partition ---------
echo "moving the partition table's backup copy to the end of ${target}"
sfdisk --quiet --no-reread --no-tell-kernel --relocate gpt-bak-std "${target}"
spec="type=${VAULT_TYPE}, name=\"${VAULT_NAME}\""
[ -z "${vault_size}" ] || spec="size=$((vault_bytes / 512)), ${spec}"
printf '%s\n' "${spec}" |
    sfdisk --quiet --no-reread --no-tell-kernel --append "${target}"
after="$(image_parts "${target}")"
[ "$(printf '%s\n' "${after}" | head -n "${nparts}")" = "${before}" ] ||
    die "the pyxisOS partitions changed; do not use this stick"
vault_nr=$((nparts + 1))
read -r vault_start vault_sectors < <(
    sfdisk --dump "${target}" | while read -r line; do
        case "${line}" in
            *"type=${VAULT_TYPE}"*)
                start="${line#*start=}"; start="${start%%,*}"
                size="${line#*size=}"; size="${size%%,*}"
                echo "${start// /} ${size// /}" ;;
        esac
    done)
[ -n "${vault_start:-}" ] || die "the vault partition was not created"

# ---- vault filesystem ---------------------------------------------------
echo "formatting the vault partition (${fs}, label ${VAULT_LABEL})"
if [ -b "${target}" ]; then
    partx --update "${target}" 2>/dev/null || blockdev --rereadpt "${target}"
    udevadm settle 2>/dev/null || true
    part="$(lsblk -nrpo NAME,PARTN "${target}" | while read -r name nr; do
        [ "${nr}" = "${vault_nr}" ] && echo "${name}"; done)"
    [ -b "${part}" ] || die "cannot find partition ${vault_nr} of ${target}"
    "${mkfs[@]}" "${part}" >/dev/null
else
    # Build the filesystem in a scratch file next to the target, then place
    # it at the partition's offset: no root and no loop device needed.
    scratch="$(mktemp "${target}.vault.XXXXXX")"
    trap 'rm -f "${scratch}"' EXIT
    truncate -s $((vault_sectors * 512)) "${scratch}"
    "${mkfs[@]}" "${scratch}" >/dev/null
    dd if="${scratch}" of="${target}" bs=1M conv=notrunc,fsync \
        oflag=seek_bytes seek=$((vault_start * 512)) status=none
fi
sync
sfdisk --verify "${target}" >/dev/null || die "the partition table does not verify"
# Every byte of the pyxisOS partitions is still the image's.
first=""; last=0
while read -r line; do
    start="${line#*start=}"; start="${start%%,*}"; start="${start// /}"
    size="${line#*size=}"; size="${size%%,*}"; size="${size// /}"
    [ -n "${first}" ] && [ "${first}" -le "${start}" ] || first="${start}"
    [ $((start + size)) -le "${last}" ] || last=$((start + size))
done <<<"${before}"
[ -n "${first}" ] && [ "${last}" -gt "${first}" ] ||
    die "cannot tell where the pyxisOS partitions are; do not use this stick"
cmp --ignore-initial=$((first * 512)) -n $(((last - first) * 512)) "${image}" "${target}" ||
    die "the pyxisOS partitions changed; do not use this stick"

echo "done: pyxisOS and a ${fs} vault partition (${VAULT_LABEL}) are on ${target}"
