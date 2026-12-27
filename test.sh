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
[ $windows -eq 0 ] && step "network code only in the TV app" scripts/check-network-code.py
if [ $windows -eq 1 ]; then
  step "clippy" cargo clippy --workspace --exclude pyxis-sysd --all-targets -- -D warnings
  step "tests" cargo test --workspace --exclude pyxis-sysd
else
  step "clippy" cargo clippy --workspace --all-targets -- -D warnings
  step "tests" cargo test --workspace
fi

if command -v semgrep >/dev/null 2>&1; then
  step "semgrep crypto" semgrep scan --config .semgrep/crypto.yml --severity ERROR --error --metrics off
  if [ $windows -eq 0 ]; then
    step "semgrep pyxisOS" scripts/semgrep-pyxis-os.sh
    if [ $quick -eq 0 ]; then
      step "semgrep fixtures" semgrep/tests/run.sh
      step "gate self-test" scripts/check-gates-selftest.sh
    fi
  fi
else
  echo -e "\n==> semgrep: skipped (semgrep not on PATH)"
fi

if [ $quick -eq 0 ]; then
  if command -v cargo-audit >/dev/null 2>&1; then
    step "cargo audit" cargo audit --deny warnings
  else
    echo -e "\n==> cargo audit: skipped (cargo-audit not on PATH)"
  fi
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
  if [ $quick -eq 0 ] && [ $windows -eq 0 ] && [ "$(uname -s)" = "Linux" ]; then
    step "flutter build linux (debug)" bash -c 'cd app && flutter build linux --debug'
  fi
else
  echo -e "\n==> flutter: skipped (flutter not on PATH)"
fi

if [ $quick -eq 0 ] && [ $windows -eq 0 ]; then
  # The network code of the Android TV app is behind Cargo features, so the
  # workspace checks above do not compile it.
  tv="remote-direct,android-tv"
  step "android tv clippy (host)" cargo clippy -p pyxis-service -p pyxis-ffi --features "$tv" --all-targets -- -D warnings
  step "android tv tests (host)" cargo test -p pyxis-service --features "$tv" --lib
  step "android tv calls (host)" cargo test -p pyxis-ffi --features "$tv" --lib calls::

  ndk="${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:-${NDK_HOME:-}}}"
  if rustup target list --installed 2>/dev/null | grep -q aarch64-linux-android \
     && [ -n "$ndk" ] && [ -d "$ndk" ]; then
    bin="$(echo "$ndk"/toolchains/llvm/prebuilt/*/bin)"
    export CC_aarch64_linux_android="$bin/aarch64-linux-android24-clang"
    export CXX_aarch64_linux_android="$bin/aarch64-linux-android24-clang++"
    export AR_aarch64_linux_android="$bin/llvm-ar"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android24-clang"
    step "android core" cargo check --target aarch64-linux-android -p pyxis-core
    step "android clippy" cargo clippy --target aarch64-linux-android -p pyxis-ffi --lib -- -D warnings
    step "android tv clippy (arm64-v8a)" cargo clippy --target aarch64-linux-android -p pyxis-ffi --lib --features "$tv" -- -D warnings
    if rustup target list --installed | grep -q armv7-linux-androideabi; then
      export CC_armv7_linux_androideabi="$bin/armv7a-linux-androideabi24-clang"
      export CXX_armv7_linux_androideabi="$bin/armv7a-linux-androideabi24-clang++"
      export AR_armv7_linux_androideabi="$bin/llvm-ar"
      export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$bin/armv7a-linux-androideabi24-clang"
      step "android tv clippy (armeabi-v7a)" cargo clippy --target armv7-linux-androideabi -p pyxis-ffi --lib --features "$tv" -- -D warnings
    else
      echo -e "\n==> android tv (armeabi-v7a): skipped (needs the armv7-linux-androideabi target)"
    fi
  else
    echo -e "\n==> android: skipped (needs the aarch64-linux-android target and ANDROID_NDK_HOME)"
  fi
fi

echo
if [ ${#failed[@]} -eq 0 ]; then echo "All checks passed."; else echo "Failed: ${failed[*]}"; exit 1; fi
