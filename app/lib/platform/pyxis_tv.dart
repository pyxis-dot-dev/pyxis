import 'package:flutter/foundation.dart';

/// True only in the Android TV build (`--dart-define=PYXIS_TV=true`).
const bool isPyxisTv = bool.fromEnvironment('PYXIS_TV');

/// Test-only override so widget tests can exercise Android TV mode without
/// recompiling with `--dart-define=PYXIS_TV=true`. Ignored in release builds.
@visibleForTesting
bool? debugPyxisTvOverride;

/// Effective Android TV flag.
bool get isPyxisTvActive =>
    kDebugMode ? (debugPyxisTvOverride ?? isPyxisTv) : isPyxisTv;
