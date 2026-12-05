#!/usr/bin/env bash
# Applies the Pyxis Android hardening to the project that
# `cargo tauri android init` generated in ../gen/android:
#
#   1. MainActivity.kt with FLAG_SECURE (no screenshots, screen recording or
#      recent-apps thumbnail of decrypted photos) and the share sheet
#      (shared files go to SharedInbox, memory only);
#   2. android:allowBackup="false" plus backup / data-extraction rules that
#      exclude everything (no cloud backup, no device-to-device copy);
#   3. the two rule files in res/xml;
#   I. the launcher icon from docs/logo.svg (res/mipmap-*/ic_launcher*.png,
#      an adaptive icon in res/mipmap-anydpi-v26 with a monochrome layer,
#      and its background in res/drawable), replacing Tauri's default;
#   4. PyxisPlugin.kt, Pyxis's own small Tauri plugin (folder picker,
#      folder listings, shared files, plain delete), next to MainActivity;
#   5. share-sheet intent filters (ACTION_SEND / ACTION_SEND_MULTIPLE for
#      images, videos, audio and other files) on MainActivity. No storage
#      permission is added: shares come with a temporary read grant.
#   Q. quick unlock with biometrics (docs/BIOMETRIC.md): QuickUnlockPlugin.kt
#      next to MainActivity, the androidx.biometric library in
#      app/build.gradle.kts, and the USE_BIOMETRIC permission (the library's
#      USE_FINGERPRINT is removed), between pyxis-quick-unlock markers.
#   F. vaults anywhere (sideload build): MANAGE_EXTERNAL_STORAGE (Android
#      11+), READ/WRITE_EXTERNAL_STORAGE up to Android 10 and
#      requestLegacyExternalStorage, between pyxis-all-files markers.
#      With PYXIS_PLAY_STORE=1 they are left out (and removed if there),
#      for a Play Store build; build that with `--features play-store`.
#
# Idempotent: running it again changes nothing. It refuses (exit 1) when the
# generated files don't look like Tauri's template any more, instead of
# guessing. Needs bash, grep, sed (GNU or BSD) and cp.
#
# Usage (from anywhere):
#   crates/pyxis-app/android-patches/apply-android-patches.sh
#   PYXIS_PLAY_STORE=1 crates/pyxis-app/android-patches/apply-android-patches.sh
set -euo pipefail

if [[ $# -ne 0 ]]; then
  echo "usage: $0" >&2
  exit 2
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
gen="$here/../gen/android"
app="$gen/app/src/main"
manifest="$app/AndroidManifest.xml"
activity="$app/java/dev/pyxis/app/MainActivity.kt"
plugin="$app/java/dev/pyxis/app/PyxisPlugin.kt"
quick_plugin="$app/java/dev/pyxis/app/QuickUnlockPlugin.kt"
gradle="$gen/app/build.gradle.kts"

if [[ ! -f "$manifest" || ! -f "$activity" ]]; then
  echo "error: $gen is missing or incomplete; run 'cargo tauri android init' in crates/pyxis-app first" >&2
  exit 1
fi

changed=0

# 1. FLAG_SECURE + share sheet. Tauri's template and the earlier patched file
# both declare the class exactly like this; anything else was edited by hand.
if cmp -s "$here/MainActivity.kt" "$activity"; then
  echo "ok: MainActivity.kt (FLAG_SECURE, share sheet)"
elif grep -q "class MainActivity : TauriActivity()" "$activity"; then
  cp "$here/MainActivity.kt" "$activity"
  echo "patched: MainActivity.kt (FLAG_SECURE, share sheet)"
  changed=1
else
  echo "error: $activity isn't Tauri's template; merge $here/MainActivity.kt by hand" >&2
  exit 1
fi

# 4. PyxisPlugin.kt
if cmp -s "$here/PyxisPlugin.kt" "$plugin"; then
  echo "ok: PyxisPlugin.kt"
else
  cp "$here/PyxisPlugin.kt" "$plugin"
  echo "patched: PyxisPlugin.kt"
  changed=1
fi

# Q1. QuickUnlockPlugin.kt
if cmp -s "$here/QuickUnlockPlugin.kt" "$quick_plugin"; then
  echo "ok: QuickUnlockPlugin.kt"
else
  cp "$here/QuickUnlockPlugin.kt" "$quick_plugin"
  echo "patched: QuickUnlockPlugin.kt"
  changed=1
fi

# Q2. androidx.biometric (BiometricPrompt) in the app's dependencies.
biometric_dep='    implementation("androidx.biometric:biometric:1.1.0") // pyxis-quick-unlock'
if [[ ! -f "$gradle" ]]; then
  echo "error: $gradle is missing; run 'cargo tauri android init' first" >&2
  exit 1
elif grep -qF "$biometric_dep" "$gradle"; then
  echo "ok: build.gradle.kts has androidx.biometric"
elif grep -q 'androidx.biometric' "$gradle"; then
  echo "error: $gradle already names androidx.biometric differently; fix it by hand" >&2
  exit 1
else
  if [[ "$(grep -c '^dependencies {' "$gradle")" != "1" ]]; then
    echo "error: expected exactly one 'dependencies {' in $gradle" >&2
    exit 1
  fi
  tmp="$(mktemp)"
  awk -v dep="$biometric_dep" '{ print } /^dependencies \{/ { print dep }' "$gradle" >"$tmp"
  cat "$tmp" >"$gradle"
  rm -f "$tmp"
  echo "patched: build.gradle.kts (androidx.biometric)"
  changed=1
fi

# 2. + 3. Backup off
mkdir -p "$app/res/xml"
for f in data_extraction_rules.xml backup_rules.xml; do
  if cmp -s "$here/res/xml/$f" "$app/res/xml/$f"; then
    echo "ok: res/xml/$f"
  else
    cp "$here/res/xml/$f" "$app/res/xml/$f"
    echo "patched: res/xml/$f"
    changed=1
  fi
done

# I. Launcher icon (the gem from docs/logo.svg on the dark tile)
for f in drawable/pyxis_launcher_background.xml \
  mipmap-anydpi-v26/ic_launcher.xml mipmap-anydpi-v26/ic_launcher_round.xml; do
  mkdir -p "$app/res/$(dirname "$f")"
  if cmp -s "$here/res/$f" "$app/res/$f"; then
    echo "ok: res/$f"
  else
    cp "$here/res/$f" "$app/res/$f"
    echo "patched: res/$f"
    changed=1
  fi
done
for d in mdpi hdpi xhdpi xxhdpi xxxhdpi; do
  mkdir -p "$app/res/mipmap-$d"
  for n in ic_launcher ic_launcher_round ic_launcher_foreground ic_launcher_monochrome; do
    f="mipmap-$d/$n.png"
    if ! cmp -s "$here/res/$f" "$app/res/$f"; then
      cp "$here/res/$f" "$app/res/$f"
      echo "patched: res/$f"
      changed=1
    fi
  done
done
echo "ok: launcher icon"

if grep -q 'android:allowBackup=' "$manifest"; then
  if grep -q 'android:allowBackup="false"' "$manifest"; then
    echo "ok: AndroidManifest.xml has allowBackup=\"false\""
  else
    echo "error: AndroidManifest.xml sets allowBackup to something else; fix it by hand" >&2
    exit 1
  fi
else
  if [[ "$(grep -c '<application' "$manifest")" != "1" ]]; then
    echo "error: expected exactly one <application in $manifest" >&2
    exit 1
  fi
  # Portable in-place edit (GNU and BSD sed): write to a temp file.
  tmp="$(mktemp)"
  sed 's|<application|<application android:allowBackup="false" android:fullBackupContent="@xml/backup_rules" android:dataExtractionRules="@xml/data_extraction_rules"|' "$manifest" >"$tmp"
  cat "$tmp" >"$manifest"
  rm -f "$tmp"
  echo "patched: AndroidManifest.xml (allowBackup=\"false\", backup rules)"
  changed=1
fi

# 5. Share-sheet intent filters, inside the (only) <activity>.
if grep -q 'android.intent.action.SEND_MULTIPLE' "$manifest"; then
  echo "ok: AndroidManifest.xml has the share-sheet intent filters"
else
  if [[ "$(grep -c '</activity>' "$manifest")" != "1" ]]; then
    echo "error: expected exactly one </activity> in $manifest" >&2
    exit 1
  fi
  tmp="$(mktemp)"
  awk -v filters="$here/share-intent-filters.xml" '
    /<\/activity>/ { while ((getline line < filters) > 0) print line; close(filters) }
    { print }
  ' "$manifest" >"$tmp"
  cat "$tmp" >"$manifest"
  rm -f "$tmp"
  echo "patched: AndroidManifest.xml (share-sheet intent filters)"
  changed=1
fi

# Q3. USE_BIOMETRIC (and USE_FINGERPRINT removed), after the first
# <uses-permission. tools:node needs the tools namespace on <manifest>.
if grep -q 'pyxis-quick-unlock begin' "$manifest"; then
  echo "ok: AndroidManifest.xml has the quick-unlock permission"
else
  if ! grep -q 'xmlns:tools=' "$manifest"; then
    if [[ "$(grep -c '<manifest xmlns:android=' "$manifest")" != "1" ]]; then
      echo "error: expected exactly one <manifest xmlns:android= in $manifest" >&2
      exit 1
    fi
    tmp="$(mktemp)"
    sed 's|<manifest xmlns:android=|<manifest xmlns:tools="http://schemas.android.com/tools" xmlns:android=|' "$manifest" >"$tmp"
    cat "$tmp" >"$manifest"
    rm -f "$tmp"
  fi
  if ! grep -q '<uses-permission' "$manifest"; then
    echo "error: no <uses-permission in $manifest to put USE_BIOMETRIC next to" >&2
    exit 1
  fi
  tmp="$(mktemp)"
  awk -v snippet="$here/quick-unlock-permissions.xml" '
    { print }
    /<uses-permission/ && !done { while ((getline line < snippet) > 0) print line; close(snippet); done = 1 }
  ' "$manifest" >"$tmp"
  cat "$tmp" >"$manifest"
  rm -f "$tmp"
  echo "patched: AndroidManifest.xml (USE_BIOMETRIC)"
  changed=1
fi

# F. Vaults anywhere: the all-files permission, unless PYXIS_PLAY_STORE=1.
legacy_attr='android:requestLegacyExternalStorage="true"'
if [[ "${PYXIS_PLAY_STORE:-0}" == "1" ]]; then
  if grep -q 'pyxis-all-files begin' "$manifest" || grep -qF "$legacy_attr" "$manifest"; then
    tmp="$(mktemp)"
    sed -e '/pyxis-all-files begin/,/pyxis-all-files end/d' -e "s| $legacy_attr||" "$manifest" >"$tmp"
    cat "$tmp" >"$manifest"
    rm -f "$tmp"
    echo "patched: AndroidManifest.xml (all-files permission removed: Play Store build)"
    changed=1
  else
    echo "ok: AndroidManifest.xml has no all-files permission (Play Store build)"
  fi
else
  if grep -q 'pyxis-all-files begin' "$manifest"; then
    echo "ok: AndroidManifest.xml has the all-files permission"
  else
    tmp="$(mktemp)"
    awk -v snippet="$here/all-files-permissions.xml" '
      { print }
      /<uses-permission/ && !done { while ((getline line < snippet) > 0) print line; close(snippet); done = 1 }
    ' "$manifest" >"$tmp"
    cat "$tmp" >"$manifest"
    rm -f "$tmp"
    echo "patched: AndroidManifest.xml (all-files permission)"
    changed=1
  fi
  if ! grep -qF "$legacy_attr" "$manifest"; then
    tmp="$(mktemp)"
    sed "s|<application|<application $legacy_attr|" "$manifest" >"$tmp"
    cat "$tmp" >"$manifest"
    rm -f "$tmp"
    echo "patched: AndroidManifest.xml (requestLegacyExternalStorage)"
    changed=1
  fi
fi

# A broken manifest only shows up later as a Gradle merge error; catch it here.
if command -v python3 >/dev/null 2>&1; then
  python3 -c 'import sys, xml.dom.minidom as m; m.parse(sys.argv[1])' "$manifest" ||
    { echo "error: $manifest is not well-formed XML" >&2; exit 1; }
fi

if [[ $changed == 1 ]]; then
  echo "done: Android hardening applied"
else
  echo "done: nothing to change"
fi
