import 'dart:io';

/// Resolves the compiled `pyxis_ffi` shared library for headless Dart tests.
///
/// Honors an explicit `PYXIS_FFI_LIB` environment variable first, then
/// automatically probes standard Cargo and Flutter build output directories so
/// plain `flutter test` runs live FFI tests whenever any build exists.
String? resolveTestFfiLibrary() {
  final env = Platform.environment['PYXIS_FFI_LIB'];
  if (env != null && env.isNotEmpty) {
    return env;
  }

  final candidates = <String>[
    if (Platform.isLinux) ...[
      '../target/debug/libpyxis_ffi.so',
      '../target/release/libpyxis_ffi.so',
      'build/linux/x64/release/bundle/lib/libpyxis_ffi.so',
      'build/linux/x64/debug/bundle/lib/libpyxis_ffi.so',
    ],
    if (Platform.isMacOS) ...[
      '../target/debug/libpyxis_ffi.dylib',
      '../target/release/libpyxis_ffi.dylib',
    ],
    if (Platform.isWindows) ...[
      r'..\target\debug\pyxis_ffi.dll',
      r'..\target\release\pyxis_ffi.dll',
    ],
  ];

  for (final path in candidates) {
    final file = File(path);
    if (file.existsSync()) {
      return file.absolute.path;
    }
  }
  return null;
}
