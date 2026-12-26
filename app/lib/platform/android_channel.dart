import 'dart:io';

import 'package:flutter/services.dart';

/// Platform channel connecting Dart to Pyxis's Android `MainActivity`.
///
/// Security note: NO cryptographic keys, passphrases, or decrypted file bytes
/// ever cross this channel. Keystore/BiometricPrompt operations and SAF file
/// descriptors run directly between Rust (`pyxis-ffi`) and Kotlin over JNI.
class PyxisAndroidChannel {
  static const MethodChannel _channel = MethodChannel('dev.pyxis.app/platform');

  /// Returns Android's app-private `filesDir` path (or `null` on desktop).
  static Future<String?> getAppFilesDir() async {
    if (!Platform.isAndroid) return null;
    return _channel.invokeMethod<String>('getAppFilesDir');
  }

  /// Keeps the screen on while Pyxis is in front, or stops doing so. A screen
  /// that turns off locks the vault, which ends whatever works on it.
  static Future<void> keepScreenOn(bool on) async {
    if (!Platform.isAndroid) return;
    await _channel.invokeMethod<void>('keepScreenOn', on);
  }

  /// Registers a callback invoked when Android delivers a new share-sheet
  /// intent (`ACTION_SEND` / `ACTION_SEND_MULTIPLE`) to the running app.
  static void setOnShareReceived(VoidCallback callback) {
    if (!Platform.isAndroid) return;
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'onShareReceived') {
        callback();
      }
    });
  }
}
