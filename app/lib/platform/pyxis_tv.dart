import 'package:flutter/foundation.dart';

/// True only in the Android TV app (`--flavor tv`), and where
/// `--dart-define=PYXIS_TV=true` asks for its screens, such as on a desktop.
const bool isPyxisTv =
    bool.fromEnvironment('PYXIS_TV') ||
    String.fromEnvironment('FLUTTER_APP_FLAVOR') == 'tv';

/// Test-only override so widget tests can exercise Android TV mode without
/// recompiling with `--dart-define=PYXIS_TV=true`. Ignored in release builds.
@visibleForTesting
bool? debugPyxisTvOverride;

/// Effective Android TV flag.
bool get isPyxisTvActive =>
    kDebugMode ? (debugPyxisTvOverride ?? isPyxisTv) : isPyxisTv;
