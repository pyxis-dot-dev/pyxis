#!/usr/bin/env bash
# Self-test for the pyxisOS Semgrep and pre-commit gates (H7, L7).
#
# Creates an isolated temporary git repository seeded from the current tree and
# proves that:
#   1. The baseline clean tree passes both the CI scanner and the pre-commit hook.
#   2. Untracked bad files do not break pre-commit (staged-only, L7), while the
#      explicit-file-list CI command catches them even when untracked (H7).
#   3. Staging a bad systemd unit (`ExecStart=/bin/sh -c true`) or a bad Rust
#      file (`Command::new("sh")`) fails both the pre-commit hook (including a
#      real `git commit`) and the CI scanner — and pre-commit still fails after
#      the working copy is fixed without re-staging (L7).
#   4. Extended B7 targets (drop-ins, `.socket` units, and
#      `mkosi.extra/etc/systemd/system` units) are caught by both gates.
#   5. An unstaged bad edit to a tracked unit does not break pre-commit, while
#      the CI scanner catches it.
set -euo pipefail

src_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

repo="$tmp/repo"
git init -q -b main "$repo"
git -C "$repo" config user.name "pyxis-selftest"
git -C "$repo" config user.email "selftest@invalid"
git -C "$repo" config commit.gpgsign false
git -C "$repo" config core.hooksPath .githooks

# Seed the temp repo with the real OS files, Semgrep config, runner, and hook.
# Intentionally omit pyxis-sysd/Cargo.toml so pre-commit exercises only the
# Semgrep gate here (fast and runnable in CI's Semgrep job without Rust/Cargo).
mkdir -p "$repo/pyxis-sysd" "$repo/semgrep" "$repo/scripts" "$repo/.githooks"
cp -R "$src_root/pyxis-sysd/src" "$repo/pyxis-sysd/src"
cp -R "$src_root/systemd" "$repo/systemd"
mkdir -p "$repo/mkosi"
for entry in "$src_root/mkosi"/*; do
    base=$(basename -- "$entry")
    case "$base" in
        pyxisos-gate-tools|image|initrd|*.raw|*.efi|*.vmlinuz|*.initrd|initrd.cpio.zst)
            continue
            ;;
    esac
    cp -R "$entry" "$repo/mkosi/$base"
done
cp "$src_root/semgrep/pyxis-os.yaml" "$repo/semgrep/pyxis-os.yaml"
cp "$src_root/scripts/semgrep-pyxis-os.sh" "$repo/scripts/semgrep-pyxis-os.sh"
cp "$src_root/.githooks/pre-commit" "$repo/.githooks/pre-commit"
chmod +x "$repo/scripts/semgrep-pyxis-os.sh" "$repo/.githooks/pre-commit"

cd "$repo"
git add .
git commit --no-verify -q -m "baseline"

expect_pass() {
    local label="$1"
    shift
    local out
    if out=$("$@" 2>&1); then
        echo "PASS: $label"
    else
        echo "FAIL: $label (expected exit 0, got $?)" >&2
        printf '%s\n' "$out" >&2
        exit 1
    fi
}

expect_fail_rule() {
    local label="$1"
    local rule="$2"
    shift 2
    local out rc=0
    out=$("$@" 2>&1) || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "FAIL: $label (expected non-zero exit for $rule, got 0)" >&2
        printf '%s\n' "$out" >&2
        exit 1
    fi
    # Semgrep wraps long rule IDs across terminal lines; collapse whitespace
    # before checking that the expected rule actually fired (not a crash).
    local compact
    compact=$(printf '%s' "$out" | tr -d ' \t\r\n')
    case "$compact" in
        *"$rule"*)
            echo "PASS: $label ($rule)"
            ;;
        *)
            echo "FAIL: $label (exited $rc without expected rule $rule)" >&2
            printf '%s\n' "$out" >&2
            exit 1
            ;;
    esac
}

# 1. Baseline clean tree passes both gates.
expect_pass "baseline CI semgrep scan passes" scripts/semgrep-pyxis-os.sh
expect_pass "baseline pre-commit hook passes" .githooks/pre-commit

# 2. Untracked bad unit + Rust file: pre-commit ignores them; CI scanner catches them.
cat > systemd/zz-selftest-bad.service <<'EOF'
[Unit]
Description=Selftest bad unit

[Service]
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictSUIDSGID=yes
ExecStart=/bin/sh -c true
EOF

cat > pyxis-sysd/src/zz_selftest_bad.rs <<'EOF'
pub fn bad() {
    let _ = std::process::Command::new("sh");
}
EOF

expect_pass "untracked bad files do not fail pre-commit (L7)" .githooks/pre-commit
expect_fail_rule "CI explicit-list scan catches untracked bad unit (H7)" \
    "pyxisos-systemd-execstart-shell" scripts/semgrep-pyxis-os.sh
expect_fail_rule "CI explicit-list scan catches untracked bad Rust file (H7)" \
    "pyxisos-sysd-no-shell-invocation" scripts/semgrep-pyxis-os.sh

# 3. Staged bad unit fails pre-commit and git commit, even after working copy is fixed.
git add systemd/zz-selftest-bad.service
expect_fail_rule "staged bad unit fails pre-commit" \
    "pyxisos-systemd-execstart-shell" .githooks/pre-commit
expect_fail_rule "staged bad unit fails git commit via hook" \
    "pyxisos-systemd-execstart-shell" git commit -m "should fail"

cat > systemd/zz-selftest-bad.service <<'EOF'
[Unit]
Description=Selftest fixed in working copy only

[Service]
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictSUIDSGID=yes
ExecStart=/usr/bin/true
EOF
expect_fail_rule "staged bad unit still fails pre-commit after unstaged working-copy fix (L7)" \
    "pyxisos-systemd-execstart-shell" .githooks/pre-commit

git reset -q HEAD -- systemd/zz-selftest-bad.service
rm -f systemd/zz-selftest-bad.service

# 4. Staged bad Rust file (`Command::new("sh")`) fails pre-commit even after working copy is fixed.
git add pyxis-sysd/src/zz_selftest_bad.rs
expect_fail_rule "staged Command::new(\"sh\") fails pre-commit" \
    "pyxisos-sysd-no-shell-invocation" .githooks/pre-commit
expect_fail_rule "staged Command::new(\"sh\") fails CI scan" \
    "pyxisos-sysd-no-shell-invocation" scripts/semgrep-pyxis-os.sh

cat > pyxis-sysd/src/zz_selftest_bad.rs <<'EOF'
pub fn ok() {}
EOF
expect_fail_rule "staged bad Rust file still fails pre-commit after unstaged fix (L7)" \
    "pyxisos-sysd-no-shell-invocation" .githooks/pre-commit

git reset -q HEAD -- pyxis-sysd/src/zz_selftest_bad.rs
rm -f pyxis-sysd/src/zz_selftest_bad.rs

# 5. Extended B7 scope: drop-in, .socket, and mkosi.extra/etc/systemd/system unit.
mkdir -p systemd/pyxis-ui.service.d
printf '[Service]\nNoNewPrivileges=no\n' > systemd/pyxis-ui.service.d/99-selftest-bad.conf
git add systemd/pyxis-ui.service.d/99-selftest-bad.conf
expect_fail_rule "staged bad service drop-in fails pre-commit (B7)" \
    "pyxisos-systemd-weakened-sandboxing" .githooks/pre-commit
expect_fail_rule "staged bad service drop-in fails CI scan (B7)" \
    "pyxisos-systemd-weakened-sandboxing" scripts/semgrep-pyxis-os.sh
git reset -q HEAD -- systemd/pyxis-ui.service.d/99-selftest-bad.conf
rm -rf systemd/pyxis-ui.service.d

printf '[Socket]\nCapabilityBoundingSet=~CAP_SYS_ADMIN\n' > systemd/zz-selftest-bad.socket
git add systemd/zz-selftest-bad.socket
expect_fail_rule "staged bad .socket unit fails pre-commit (B7)" \
    "pyxisos-systemd-capability-deny-list" .githooks/pre-commit
expect_fail_rule "staged bad .socket unit fails CI scan (B7)" \
    "pyxisos-systemd-capability-deny-list" scripts/semgrep-pyxis-os.sh
git reset -q HEAD -- systemd/zz-selftest-bad.socket
rm -f systemd/zz-selftest-bad.socket

mkdir -p mkosi/mkosi.extra/etc/systemd/system
cat > mkosi/mkosi.extra/etc/systemd/system/zz-selftest-bad.service <<'EOF'
[Service]
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictSUIDSGID=yes
ExecStart=/bin/sh -c true
EOF
git add mkosi/mkosi.extra/etc/systemd/system/zz-selftest-bad.service
expect_fail_rule "staged bad mkosi.extra systemd unit fails pre-commit (B7)" \
    "pyxisos-systemd-execstart-shell" .githooks/pre-commit
expect_fail_rule "staged bad mkosi.extra systemd unit fails CI scan (B7)" \
    "pyxisos-systemd-execstart-shell" scripts/semgrep-pyxis-os.sh
git reset -q HEAD -- mkosi/mkosi.extra/etc/systemd/system/zz-selftest-bad.service
rm -rf mkosi/mkosi.extra/etc/systemd/system

# 6. Unstaged bad edit to a tracked unit does not break pre-commit, but fails CI scan.
printf '\nExecStartPre=/bin/sh -c true\n' >> systemd/pyxis-ui.service
expect_pass "unstaged bad edit to tracked unit does not fail pre-commit (L7)" .githooks/pre-commit
expect_fail_rule "CI scan catches bad edit in working tree" \
    "pyxisos-systemd-execstart-shell" scripts/semgrep-pyxis-os.sh
git checkout -- systemd/pyxis-ui.service

echo "All gate self-tests passed."
