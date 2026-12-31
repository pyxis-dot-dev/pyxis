import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:pyxis/platform/pyxis_os.dart';

/// Picks the single `libmpv` this process uses, for `media_kit` and for
/// Pyxis's own `mpv_stream_cb_add_ro` lookup alike.
///
/// On Linux, `libmedia_kit_video_plugin.so` is linked against `libmpv.so.2`
/// and is loaded with the executable, so one `libmpv` is already mapped before
/// `main` runs. Left to itself, `media_kit` then `dlopen`s `libmpv.so` first.
/// In a bundle that ships `libmpv.so.2` without a `libmpv.so` link (the
/// AppImage), that name resolves to the host's `/usr/lib/libmpv.so`, a second
/// copy. A handle made by one copy and passed to the other (the video plugin's
/// `mpv_render_context_create`, or `mpv_stream_cb_add_ro`) aborts in mpv's
/// option code (`m_config_cache_from_shadow: group_index >= 0`) or corrupts
/// memory. So on Linux we name the already-linked copy explicitly.
abstract final class LibmpvLibrary {
  static String? _path;
  static bool _resolved = false;

  /// The library name or path to hand to `MediaKit.ensureInitialized`, or
  /// `null` to let `media_kit` search its default names (non-Linux hosts, or
  /// a Linux build without the video plugin).
  static String? get path {
    if (!_resolved) {
      _resolved = true;
      _path = Platform.isLinux ? _linkedLinuxLibmpv() : null;
    }
    return _path;
  }

  /// Address of `mpv_stream_cb_add_ro` in the same `libmpv` that `media_kit`
  /// creates its handles with, or `0` if it cannot be found.
  static int streamCbAddRoAddress() {
    const symbol = 'mpv_stream_cb_add_ro';
    for (final name in _candidates()) {
      try {
        final lib = ffi.DynamicLibrary.open(name);
        if (lib.providesSymbol(symbol)) {
          return lib.lookup<ffi.Void>(symbol).address;
        }
      } catch (_) {}
    }
    try {
      final proc = ffi.DynamicLibrary.process();
      if (proc.providesSymbol(symbol)) {
        return proc.lookup<ffi.Void>(symbol).address;
      }
    } catch (_) {}
    return 0;
  }

  /// The names `media_kit` 1.2.x tries, in its order (`native_library.dart`),
  /// so that without an explicit [path] both sides still land on one copy.
  static List<String> _candidates() {
    final explicit = path;
    if (explicit != null) return [explicit];
    // Honor LIBMPV_LIBRARY_PATH on Linux (AppImage sets it) and non-release
    // builds, but never on pyxisOS or release builds of other platforms.
    final env = (!kPyxisOs && (!kReleaseMode || Platform.isLinux))
        ? Platform.environment['LIBMPV_LIBRARY_PATH']
        : null;
    return [
      if (env != null && env.isNotEmpty) env,
      if (Platform.isLinux) ...['libmpv.so', 'libmpv.so.2', 'libmpv.so.1'],
      if (Platform.isAndroid) 'libmpv.so',
      if (Platform.isWindows) ...['libmpv-2.dll', 'mpv-2.dll', 'mpv-1.dll'],
      if (Platform.isMacOS || Platform.isIOS) 'Mpv.framework/Mpv',
    ];
  }

  /// Absolute path of the `libmpv` already loaded into the process, found by
  /// asking `dladdr` which object defines the global `mpv_create`.
  static String? _linkedLinuxLibmpv() {
    try {
      final proc = ffi.DynamicLibrary.process();
      if (!proc.providesSymbol('mpv_create') ||
          !proc.providesSymbol('dladdr')) {
        return null;
      }
      final mpvCreate = proc.lookup<ffi.Void>('mpv_create');
      final dladdr = proc.lookupFunction<
          ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<_DlInfo>),
          int Function(ffi.Pointer<ffi.Void>, ffi.Pointer<_DlInfo>)>('dladdr');
      final info = _calloc<_DlInfo>(proc, ffi.sizeOf<_DlInfo>());
      if (info == ffi.nullptr) return null;
      try {
        if (dladdr(mpvCreate, info) == 0) return null;
        final fname = info.ref.dliFname;
        if (fname == ffi.nullptr) return null;
        final path = _cString(fname);
        return path.startsWith('/') ? path : null;
      } finally {
        _free(proc, info.cast());
      }
    } catch (_) {
      return null;
    }
  }

  static ffi.Pointer<T> _calloc<T extends ffi.NativeType>(
    ffi.DynamicLibrary proc,
    int size,
  ) {
    final calloc = proc.lookupFunction<
        ffi.Pointer<ffi.Void> Function(ffi.Size, ffi.Size),
        ffi.Pointer<ffi.Void> Function(int, int)>('calloc');
    return calloc(1, size).cast<T>();
  }

  static void _free(ffi.DynamicLibrary proc, ffi.Pointer<ffi.Void> p) {
    proc.lookupFunction<ffi.Void Function(ffi.Pointer<ffi.Void>),
        void Function(ffi.Pointer<ffi.Void>)>('free')(p);
  }

  static String _cString(ffi.Pointer<ffi.Uint8> p) {
    var len = 0;
    while (p[len] != 0) {
      len++;
    }
    return utf8.decode(p.asTypedList(len));
  }
}

/// glibc `Dl_info`.
final class _DlInfo extends ffi.Struct {
  external ffi.Pointer<ffi.Uint8> dliFname;
  external ffi.Pointer<ffi.Void> dliFbase;
  external ffi.Pointer<ffi.Char> dliSname;
  external ffi.Pointer<ffi.Void> dliSaddr;
}
