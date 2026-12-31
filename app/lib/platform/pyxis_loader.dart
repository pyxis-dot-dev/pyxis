import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:pyxis/bridge/frb_generated.dart';
import 'package:pyxis/platform/pyxis_os.dart';

/// Initializes `flutter_rust_bridge` and loads `pyxis_ffi` on all platforms.
///
/// Supports an explicit [libraryPath] or, in non-release non-pyxisOS builds,
/// a `PYXIS_FFI_LIB` environment variable override for headless tests.
Future<void> initPyxisBridge({String? libraryPath}) async {
  final envOverride = (!kReleaseMode && !kPyxisOs)
      ? Platform.environment['PYXIS_FFI_LIB']
      : null;
  final override = (libraryPath != null && libraryPath.isNotEmpty)
      ? libraryPath
      : envOverride;
  if (override != null && override.isNotEmpty) {
    await RustLib.init(externalLibrary: ExternalLibrary.open(override));
    return;
  }

  if (Platform.isAndroid || Platform.isLinux) {
    await RustLib.init(externalLibrary: ExternalLibrary.open('libpyxis_ffi.so'));
    return;
  }
  if (Platform.isWindows) {
    await RustLib.init(externalLibrary: ExternalLibrary.open('pyxis_ffi.dll'));
    return;
  }
  if (Platform.isMacOS || Platform.isIOS) {
    await RustLib.init(
      externalLibrary: ExternalLibrary.open('libpyxis_ffi.dylib'),
    );
    return;
  }

  await RustLib.init();
}
