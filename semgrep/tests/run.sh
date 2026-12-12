#!/bin/sh
# Run the fixtures in semgrep/tests/ against semgrep/pyxis-os.yaml.
#
# `semgrep --test` ignores each rule's paths: and parses every fixture with
# every language in the config, so a systemd fixture next to the Rust rules is a
# Rust parse error (and fails the run). This script splits the config by
# language (rust / generic) into a temporary directory and tests each half on
# its own fixtures. Usage: semgrep/tests/run.sh   (from anywhere)
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
config="$here/../pyxis-os.yaml"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# One rule starts at each "  - id:" line; route it by its "languages:" line.
awk -v rust="$tmp/rust.yaml" -v generic="$tmp/generic.yaml" '
    function flush() {
        if (block == "") return
        if (lang == "rust") print block > rust
        else if (lang == "generic") print block > generic
        else { print "unrouted rule: " block > "/dev/stderr"; bad = 1 }
        block = ""; lang = ""
    }
    BEGIN { print "rules:" > rust; print "rules:" > generic }
    /^  - id: / { flush(); inrule = 1 }
    !inrule { next }
    /^    languages: \[rust\]/ { lang = "rust" }
    /^    languages: \[generic\]/ { lang = "generic" }
    { block = (block == "" ? $0 : block "\n" $0) }
    END { flush(); exit bad }
' "$config"

status=0
semgrep --test --metrics=off --config "$tmp/rust.yaml" "$here/rust/pyxis-os.rs" || status=1
for fixture in "$here"/systemd/*; do
    semgrep --test --metrics=off --config "$tmp/generic.yaml" "$fixture" || status=1
done

# Scope check (B7): --test ignores paths:, so prove with a real scan that the
# systemd rules reach .socket units and unit drop-ins, and do not reach
# manager config drop-ins (system.conf.d) or unrelated *.conf files.
scope="$tmp/scope"
mkdir -p "$scope/systemd/foo.service.d" "$scope/systemd/foo.mount.d" \
    "$scope/mkosi/mkosi.extra/etc/systemd/system/bar.service.d" \
    "$scope/mkosi/mkosi.extra/etc/systemd/system.conf.d"
line='CapabilityBoundingSet=~CAP_SYS_ADMIN'
for f in systemd/foo.socket systemd/foo.service.d/10-x.conf \
    systemd/foo.mount.d/10-x.conf \
    mkosi/mkosi.extra/etc/systemd/system/bar.socket \
    mkosi/mkosi.extra/etc/systemd/system/bar.service.d/10-x.conf; do
    printf '%s\n' "$line" > "$scope/$f"
done
printf '%s\n' "$line" > "$scope/mkosi/mkosi.extra/etc/systemd/system.conf.d/10-x.conf"
printf '%s\n' "$line" > "$scope/mkosi/other.conf"
expected='mkosi/mkosi.extra/etc/systemd/system/bar.service.d/10-x.conf
mkosi/mkosi.extra/etc/systemd/system/bar.socket
systemd/foo.mount.d/10-x.conf
systemd/foo.service.d/10-x.conf
systemd/foo.socket'
actual=$(cd "$scope" && semgrep scan --metrics=off --quiet --config "$config" \
    --json systemd mkosi |
    python3 -c 'import json, sys
print("\n".join(sorted({r["path"] for r in json.load(sys.stdin)["results"]
    if r["check_id"].endswith("pyxisos-systemd-capability-deny-list")})))')
if [ "$actual" = "$expected" ]; then
    echo "scope: OK (.socket units and unit drop-ins scanned)"
else
    echo "scope: FAILED"; echo "expected:"; echo "$expected"; echo "actual:"; echo "$actual"
    status=1
fi
# Required confinement (B7): whole-unit rule, so test it with a real scan:
# the shipped units pass, and each one loses a directive in turn and fails.
req="$tmp/required"
mkdir -p "$req"
repo="$here/../.."
for unit in pyxis-ui.service pyxis-sysd.service; do
    for directive in CapabilityBoundingSet SystemCallFilter DevicePolicy; do
        sed "/^$directive[ \t]*=/d" "$repo/systemd/$unit" > "$req/$unit"
        found=$(cd "$req" && semgrep scan --metrics=off --quiet --config "$config" \
            --json "$unit" | python3 -c 'import json, sys
print(sum(r["check_id"].endswith("pyxisos-systemd-required-confinement")
          for r in json.load(sys.stdin)["results"]))')
        if [ "$found" = 0 ]; then
            echo "required: FAILED ($unit without $directive passed)"; status=1
        fi
    done
    cp "$repo/systemd/$unit" "$req/$unit"
    found=$(cd "$req" && semgrep scan --metrics=off --quiet --config "$config" \
        --json "$unit" | python3 -c 'import json, sys
print(sum(r["check_id"].endswith("pyxisos-systemd-required-confinement")
          for r in json.load(sys.stdin)["results"]))')
    if [ "$found" != 0 ]; then
        echo "required: FAILED (shipped $unit flagged)"; status=1
    fi
done
[ "$status" = 0 ] && echo "required: OK (each missing directive is caught)"
exit "$status"
