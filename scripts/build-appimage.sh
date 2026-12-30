#!/usr/bin/env bash
# Build Pyxis-x86_64.AppImage from the Flutter Linux release bundle.
#
# Usage:
#   scripts/build-appimage.sh [--skip-flutter-build] [--max-glibc X.Y] [--out PATH]
#
# The AppImage starts only on systems whose glibc is at least as new as that of
# the build machine. --max-glibc fails the build if it needs a newer one than
# X.Y; the release uses it.
#
# Environment:
#   FLUTTER           flutter binary (default: `flutter` on PATH)
#   APPIMAGETOOL      appimagetool binary (default: `appimagetool` on PATH)
#   APPIMAGE_RUNTIME  type-2 AppImage runtime (runtime-x86_64), used with
#                     mksquashfs when appimagetool is not available
#
# The AppImage bundles libmpv, FFmpeg, GTK and their dependencies, minus the
# libraries that must come from the host (glibc, GL/EGL/GBM drivers, X11/xcb,
# Wayland client, ALSA/JACK/PipeWire, fontconfig/freetype/harfbuzz; the usual
# AppImage excludelist).
#
# libmpv: exactly one copy may be loaded. The video plugin links
# libmpv.so.2, while media_kit's Dart side dlopen()s `libmpv.so` first; if
# that name is missing from the bundle it resolves to the host's libmpv and the
# app aborts in mpv (`m_config_cache_from_shadow: group_index >= 0`) as soon as
# a video opens. So the AppDir gets a `libmpv.so` link, AppRun exports
# LIBMPV_LIBRARY_PATH, and the app itself (lib/media/libmpv_library.dart)
# names the linked copy. check_single_libmpv below refuses a broken AppDir.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/app"
BUNDLE="$APP/build/linux/x64/release/bundle"
PKG="$APP/linux/packaging"
WORK="$ROOT/build/appimage"
APPDIR="$WORK/Pyxis.AppDir"
OUT="$ROOT/build/Pyxis-x86_64.AppImage"
APP_ID="dev.pyxis.app"
BUILD_FLUTTER=1
MAX_GLIBC=""

die() { echo "build-appimage: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-flutter-build) BUILD_FLUTTER=0 ;;
    --max-glibc) shift; [ $# -gt 0 ] || die "--max-glibc needs a version"; MAX_GLIBC="$1" ;;
    --out) shift; [ $# -gt 0 ] || die "--out needs a path"; OUT="$1" ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done

[ "$(uname -m)" = x86_64 ] || die "only x86_64 is supported"

if [ "$BUILD_FLUTTER" = 1 ]; then
  (cd "$APP" && "${FLUTTER:-flutter}" build linux --release)
fi
[ -x "$BUNDLE/pyxis" ] || die "no release bundle at $BUNDLE"

# Host-provided libraries (sonames), after the AppImage project's excludelist.
EXCLUDE_RE='^(ld-linux.*|libc|libm|libmvec|libdl|libpthread|librt|libresolv|libutil|libanl|libnsl|libBrokenLocale|libgcc_s|libstdc\+\+|libz|libexpat|libgmp|libcom_err|libGL|libGLX|libGLdispatch|libEGL|libGLESv2|libOpenGL|libgbm|libdrm|libdrm_.*|libX11|libX11-xcb|libxcb|libxcb-dri2|libxcb-dri3|libxcb-glx|libxcb-present|libxcb-sync|libxshmfence|libwayland-client|libwayland-server|libasound|libjack|libpipewire-0\.3|libfontconfig|libfreetype|libharfbuzz|libfribidi|libgpg-error|libuuid)\.so(\..*)?$'

rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/lib" \
  "$APPDIR/usr/share/applications" \
  "$APPDIR/usr/share/icons/hicolor/256x256/apps" \
  "$APPDIR/usr/share/icons/hicolor/scalable/apps"

# The Flutter bundle keeps its own layout (pyxis, data/, lib/) under usr/bin.
cp -a "$BUNDLE/." "$APPDIR/usr/bin/"

# Collect the shared-library closure of the executable, its bundled libs and
# libmpv, resolved against the build host.
declare -A SEEN=()
copy_deps() {
  local elf="$1" name path
  while read -r name path; do
    [ -n "$path" ] || continue
    name="${name##*/}"
    [ -n "${SEEN[$name]:-}" ] && continue
    SEEN[$name]=1
    [[ "$name" =~ $EXCLUDE_RE ]] && continue
    [ -e "$APPDIR/usr/bin/lib/$name" ] && continue
    cp -L "$path" "$APPDIR/usr/lib/$name"
    copy_deps "$path"
  done < <(LD_LIBRARY_PATH="$APPDIR/usr/bin/lib" ldd "$elf" 2>/dev/null \
             | awk '$2 == "=>" && $3 ~ /^\// { print $1, $3 }')
  if LD_LIBRARY_PATH="$APPDIR/usr/bin/lib" ldd "$elf" 2>/dev/null | grep -q 'not found'; then
    LD_LIBRARY_PATH="$APPDIR/usr/bin/lib" ldd "$elf" 2>/dev/null | grep 'not found' >&2
    die "unresolved dependency of $elf"
  fi
}
copy_deps "$APPDIR/usr/bin/pyxis"
for so in "$APPDIR"/usr/bin/lib/*.so; do copy_deps "$so"; done
[ -e "$APPDIR/usr/lib/libmpv.so.2" ] || die "libmpv.so.2 was not bundled"

# media_kit tries `libmpv.so` first: point it at the bundled copy.
ln -s libmpv.so.2 "$APPDIR/usr/lib/libmpv.so"

cat > "$APPDIR/AppRun" <<'EOF'
#!/bin/sh
set -eu
HERE="$(dirname "$(readlink -f "$0")")"
export LD_LIBRARY_PATH="$HERE/usr/bin/lib:$HERE/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
# One libmpv for media_kit, the video plugin and the pyxis:// stream protocol.
export LIBMPV_LIBRARY_PATH="$HERE/usr/lib/libmpv.so.2"
exec "$HERE/usr/bin/pyxis" "$@"
EOF
chmod 0755 "$APPDIR/AppRun"

cp "$PKG/$APP_ID.desktop" "$APPDIR/$APP_ID.desktop"
cp "$PKG/$APP_ID.desktop" "$APPDIR/usr/share/applications/$APP_ID.desktop"
cp "$PKG/$APP_ID.png" "$APPDIR/$APP_ID.png"
cp "$PKG/$APP_ID.png" "$APPDIR/usr/share/icons/hicolor/256x256/apps/$APP_ID.png"
cp "$PKG/$APP_ID.svg" "$APPDIR/usr/share/icons/hicolor/scalable/apps/$APP_ID.svg"
ln -s "$APP_ID.png" "$APPDIR/.DirIcon"

# Refuse an AppDir in which the plugin's libmpv and media_kit's libmpv differ,
# or a bundled library carries a build-machine RUNPATH.
check_single_libmpv() {
  local env=(env -i PATH=/usr/bin:/bin
    LD_LIBRARY_PATH="$APPDIR/usr/bin/lib:$APPDIR/usr/lib")
  local plugin dart
  plugin="$("${env[@]}" ldd "$APPDIR/usr/bin/lib/libmedia_kit_video_plugin.so" \
             | awk '$1 == "libmpv.so.2" { print $3 }')"
  dart="$("${env[@]}" python3 -I -c '
import ctypes, ctypes.util, sys
class LM(ctypes.Structure): pass
LM._fields_ = [("addr", ctypes.c_void_p), ("name", ctypes.c_char_p),
               ("ld", ctypes.c_void_p), ("next", ctypes.POINTER(LM)),
               ("prev", ctypes.POINTER(LM))]
dl = ctypes.CDLL(None)
h = ctypes.CDLL("libmpv.so")._handle
lm = ctypes.POINTER(LM)()
dl.dlinfo(ctypes.c_void_p(h), 2, ctypes.byref(lm))
sys.stdout.write(lm.contents.name.decode())')"
  [ -n "$plugin" ] || die "video plugin does not resolve libmpv.so.2"
  [ "$(readlink -f "$plugin")" = "$(readlink -f "$dart")" ] ||
    die "two libmpv copies: plugin=$plugin, libmpv.so=$dart"
}
check_single_libmpv

for so in "$APPDIR"/usr/bin/lib/*.so; do
  if readelf -d "$so" | grep -E 'R(UN)?PATH' | grep -v '\$ORIGIN' | grep -q .; then
    die "$(basename "$so") has a build-machine RUNPATH"
  fi
done

# The newest glibc that a file in the AppDir asks for.
newest_glibc() {
  local elf
  while IFS= read -r -d '' elf; do
    [ "$(head -c 4 "$elf" | tr -d '\0')" = $'\x7fELF' ] || continue
    readelf --wide --version-info "$elf" |
      sed -n 's/.*Name: GLIBC_\([0-9][0-9.]*\).*/\1/p' | sed "s|\$| ${elf#"$APPDIR"/}|"
  done < <(find "$APPDIR" -type f -print0) | sort -V | tail -n 1
}
read -r needs_glibc needs_glibc_for <<<"$(newest_glibc)"
[ -n "$needs_glibc" ] || die "could not tell which glibc is needed"
echo "build-appimage: needs glibc $needs_glibc ($needs_glibc_for)"
if [ -n "$MAX_GLIBC" ] &&
    [ "$(printf '%s\n' "$MAX_GLIBC" "$needs_glibc" | sort -V | tail -n 1)" != "$MAX_GLIBC" ]; then
  die "$needs_glibc_for needs glibc $needs_glibc, but at most $MAX_GLIBC is allowed: build on an older system"
fi

mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"
if command -v "${APPIMAGETOOL:-appimagetool}" >/dev/null 2>&1; then
  ARCH=x86_64 "${APPIMAGETOOL:-appimagetool}" --no-appstream "$APPDIR" "$OUT"
elif [ -n "${APPIMAGE_RUNTIME:-}" ]; then
  [ -f "$APPIMAGE_RUNTIME" ] || die "APPIMAGE_RUNTIME not found: $APPIMAGE_RUNTIME"
  command -v mksquashfs >/dev/null || die "mksquashfs is required"
  mksquashfs "$APPDIR" "$WORK/root.squashfs" -root-owned -noappend \
    -comp zstd -quiet >/dev/null
  cat "$APPIMAGE_RUNTIME" "$WORK/root.squashfs" > "$OUT"
  rm -f "$WORK/root.squashfs"
  chmod 0755 "$OUT"
else
  die "need appimagetool on PATH or APPIMAGE_RUNTIME=<runtime-x86_64>"
fi
echo "build-appimage: wrote $OUT"
