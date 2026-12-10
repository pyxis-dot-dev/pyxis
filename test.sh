#!/usr/bin/env bash
# Runs the same checks as CI, locally. Works on Linux and Windows (Git Bash).
#   ./test.sh          all checks (Rust + Flutter + optional Android check)
#   ./test.sh --quick  Rust fmt/clippy/test + Flutter analyze/test (skip Android check)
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

if command -v semgrep >/dev/null 2>&1; then
  step "semgrep" semgrep scan --config .semgrep/crypto.yml --severity ERROR --error --metrics off
else
  echo -e "\n==> semgrep: skipped (semgrep not on PATH)"
fi

if command -v flutter >/dev/null 2>&1; then
  step "pyxis-ffi build" cargo build -p pyxis-ffi
  target_dir="${CARGO_TARGET_DIR:-$(pwd)/target}"
  if [ $windows -eq 1 ]; then
    ffi_lib="$target_dir/debug/pyxis_ffi.dll"
  elif [ "$(uname -s)" = "Darwin" ]; then
    ffi_lib="$target_dir/debug/libpyxis_ffi.dylib"
  else
    ffi_lib="$target_dir/debug/libpyxis_ffi.so"
  fi
  step "flutter analyze" bash -c 'cd app && flutter analyze'
  step "flutter test" bash -c "cd app && PYXIS_FFI_LIB=\"$ffi_lib\" flutter test"
else
  echo -e "\n==> flutter: skipped (flutter not on PATH)"
fi

if [ $quick -eq 0 ] && [ $windows -eq 0 ]; then
  if rustup target list --installed 2>/dev/null | grep -q aarch64-linux-android \
     && [ -n "${ANDROID_NDK_HOME:-${NDK_HOME:-}}" ]; then
    ndk="${ANDROID_NDK_HOME:-$NDK_HOME}"
    bin="$(echo "$ndk"/toolchains/llvm/prebuilt/*/bin)"
    export CC_aarch64_linux_android="$bin/aarch64-linux-android24-clang"
    export CXX_aarch64_linux_android="$bin/aarch64-linux-android24-clang++"
    export AR_aarch64_linux_android="$bin/llvm-ar"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android24-clang"
    step "android core" cargo check --target aarch64-linux-android -p pyxis-core
    step "android clippy" cargo clippy --target aarch64-linux-android -p pyxis-ffi --lib -- -D warnings
  else
    echo -e "\n==> android: skipped (needs the aarch64-linux-android target and ANDROID_NDK_HOME)"
  fi
fi

echo
if [ ${#failed[@]} -eq 0 ]; then echo "All checks passed."; else echo "Failed: ${failed[*]}"; exit 1; fi
