#!/usr/bin/env bash
# Runs the same checks as CI, locally. Works on Linux and on Windows (Git Bash).
#   ./test.sh          all checks for this system
#   ./test.sh --quick  skip the UI scenarios and Android check
set -uo pipefail
cd "$(dirname "$0")"

quick=0; [ "${1:-}" = "--quick" ] && quick=1
failed=()

step() {
  local name="$1"; shift
  echo -e "\n==> $name"
  if "$@"; then echo "    ok"; else echo "    FAILED"; failed+=("$name"); fi
}

windows=0
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) windows=1 ;; esac

[ $windows -eq 0 ] && step "fmt" cargo fmt --all -- --check
step "clippy" cargo clippy --workspace --all-targets -- -D warnings
step "tests" cargo test --workspace
step "node tests" bash -c 'node --test crates/pyxis-app/ui-test/*.test.mjs'

# Python for the UI scenarios: $PYXIS_PYTHON, else ~/.venvs/pyxis if present, else python.
py="${PYXIS_PYTHON:-python}"
[ -z "${PYXIS_PYTHON:-}" ] && [ -x "$HOME/.venvs/pyxis/bin/python" ] && py="$HOME/.venvs/pyxis/bin/python"

if [ $quick -eq 0 ] && [ $windows -eq 0 ]; then
  step "UI scenarios" "$py" crates/pyxis-app/ui-test/run_ui_tests.py
  if rustup target list --installed 2>/dev/null | grep -q aarch64-linux-android \
     && [ -n "${ANDROID_NDK_HOME:-${NDK_HOME:-}}" ]; then
    ndk="${ANDROID_NDK_HOME:-$NDK_HOME}"
    bin="$(echo "$ndk"/toolchains/llvm/prebuilt/*/bin)"
    export CC_aarch64_linux_android="$bin/aarch64-linux-android24-clang"
    export CXX_aarch64_linux_android="$bin/aarch64-linux-android24-clang++"
    export AR_aarch64_linux_android="$bin/llvm-ar"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android24-clang"
    step "android core" cargo check --target aarch64-linux-android -p pyxis-core
    step "android clippy" cargo clippy --target aarch64-linux-android -p pyxis-app --lib -- -D warnings
  else
    echo -e "\n==> android: skipped (needs the aarch64-linux-android target and ANDROID_NDK_HOME)"
  fi
fi

echo
if [ ${#failed[@]} -eq 0 ]; then echo "All checks passed."; else echo "Failed: ${failed[*]}"; exit 1; fi
