import 'dart:io';

import 'package:flutter/services.dart';

import 'pyxis_os.dart';

/// Platform channel receiving native file drag-and-drop events from the Linux
/// (GTK3) and Windows (Win32) runners (`dev.pyxis/drag_drop`).
///
/// No-op on Android and on pyxisOS kiosk builds.
class DesktopDropChannel {
  static const MethodChannel _channel = MethodChannel('dev.pyxis/drag_drop');

  static bool get _supported =>
      !isPyxisOs && (Platform.isLinux || Platform.isWindows || Platform.isMacOS);

  /// Registers callbacks for drag hover, drop, and leave events.
  static void register({
    required void Function() onHover,
    required void Function(List<String> paths) onDrop,
    required void Function() onLeave,
  }) {
    if (!_supported) return;
    _channel.setMethodCallHandler((MethodCall call) async {
      switch (call.method) {
        case 'hover':
          onHover();
        case 'leave':
          onLeave();
        case 'drop':
          final Object? args = call.arguments;
          if (args is List<Object?>) {
            final List<String> paths = <String>[
              for (final Object? item in args)
                if (item is String && item.isNotEmpty) item,
            ];
            if (paths.isNotEmpty) {
              onDrop(paths);
            }
          }
      }
    });
  }

  /// Unregisters the drag-and-drop method call handler.
  static void unregister() {
    if (!_supported) return;
    _channel.setMethodCallHandler(null);
  }
}
