import 'dart:io';

import 'package:flutter/services.dart';

/// Metadata for a Pyxis vault discovered on a mounted removable USB drive.
///
/// Only filesystem paths and layout flags are returned — never vault contents.
class AndroidUsbVault {
  const AndroidUsbVault({
    required this.volumeLabel,
    required this.volumeRoot,
    required this.vaultName,
    required this.vaultPath,
    required this.isPackLayout,
  });

  final String volumeLabel;
  final String volumeRoot;
  final String vaultName;
  final String vaultPath;
  final bool isPackLayout;

  static AndroidUsbVault? fromMap(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final volumeLabel = raw['volumeLabel'];
    final volumeRoot = raw['volumeRoot'];
    final vaultName = raw['vaultName'];
    final vaultPath = raw['vaultPath'];
    final isPackLayout = raw['isPackLayout'];
    if (volumeLabel is! String ||
        volumeRoot is! String ||
        vaultName is! String ||
        vaultPath is! String ||
        isPackLayout is! bool) {
      return null;
    }
    return AndroidUsbVault(
      volumeLabel: volumeLabel,
      volumeRoot: volumeRoot,
      vaultName: vaultName,
      vaultPath: vaultPath,
      isPackLayout: isPackLayout,
    );
  }
}

/// Metadata for a candidate keyfile discovered on a mounted removable USB drive.
///
/// Only filesystem paths and byte lengths are returned — keyfile bytes are read
/// and hashed directly in Rust.
class AndroidUsbKeyfile {
  const AndroidUsbKeyfile({
    required this.volumeLabel,
    required this.fileName,
    required this.filePath,
    required this.sizeBytes,
  });

  final String volumeLabel;
  final String fileName;
  final String filePath;
  final int sizeBytes;

  static AndroidUsbKeyfile? fromMap(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final volumeLabel = raw['volumeLabel'];
    final fileName = raw['fileName'];
    final filePath = raw['filePath'];
    final sizeBytes = raw['sizeBytes'];
    if (volumeLabel is! String ||
        fileName is! String ||
        filePath is! String ||
        sizeBytes is! int) {
      return null;
    }
    return AndroidUsbKeyfile(
      volumeLabel: volumeLabel,
      fileName: fileName,
      filePath: filePath,
      sizeBytes: sizeBytes,
    );
  }
}

/// Platform channel connecting Dart to Pyxis's Android `MainActivity`.
///
/// Security note: NO cryptographic keys, passphrases, transport credentials, or
/// decrypted file bytes ever cross this channel. Keystore/BiometricPrompt
/// operations, remote credential wrapping, and SAF file descriptors run directly
/// between Rust (`pyxis-ffi`) and Kotlin over JNI.
class PyxisAndroidChannel {
  static const MethodChannel _channel = MethodChannel('dev.pyxis.app/platform');

  static VoidCallback? _onShareReceived;
  static void Function(String? path)? _onUsbEjected;
  static bool _handlerInstalled = false;

  static void _ensureHandlerInstalled() {
    if (_handlerInstalled) return;
    _handlerInstalled = true;
    _channel.setMethodCallHandler((call) async {
      switch (call.method) {
        case 'onShareReceived':
          _onShareReceived?.call();
        case 'onUsbEjected':
          final arg = call.arguments;
          _onUsbEjected?.call(arg is String ? arg : null);
      }
    });
  }

  /// Returns Android's app-private `filesDir` path (or `null` on desktop).
  static Future<String?> getAppFilesDir() async {
    if (!Platform.isAndroid) return null;
    return _channel.invokeMethod<String>('getAppFilesDir');
  }

  /// Returns `true` when running on an Android TV / Google TV device.
  static Future<bool> isAndroidTv() async {
    if (!Platform.isAndroid) return false;
    try {
      final result = await _channel.invokeMethod<bool>('isAndroidTv');
      return result ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Keeps the screen on while Pyxis is in front, or stops doing so. A screen
  /// that turns off locks the vault, which ends whatever works on it.
  static Future<void> keepScreenOn(bool on) async {
    if (!Platform.isAndroid) return;
    await _channel.invokeMethod<void>('keepScreenOn', on);
  }

  /// Whether USB drives can be read. If not, Android now asks for access.
  static Future<bool> askForUsbAccess() async {
    if (!Platform.isAndroid) return true;
    return await _channel.invokeMethod<bool>('askForUsbAccess') ?? true;
  }

  /// Lists read-only Pyxis vaults found on mounted removable USB drives.
  static Future<List<AndroidUsbVault>> listUsbVaults() async {
    if (!Platform.isAndroid) return const [];
    try {
      final raw = await _channel.invokeMethod<List<Object?>>('listUsbVaults');
      if (raw == null) return const [];
      return [
        for (final item in raw) ?AndroidUsbVault.fromMap(item),
      ];
    } on MissingPluginException {
      return const [];
    } on PlatformException {
      return const [];
    }
  }

  /// Lists candidate keyfiles found on mounted removable USB drives.
  static Future<List<AndroidUsbKeyfile>> listUsbKeyfiles() async {
    if (!Platform.isAndroid) return const [];
    try {
      final raw = await _channel.invokeMethod<List<Object?>>('listUsbKeyfiles');
      if (raw == null) return const [];
      return [
        for (final item in raw) ?AndroidUsbKeyfile.fromMap(item),
      ];
    } on MissingPluginException {
      return const [];
    } on PlatformException {
      return const [];
    }
  }

  /// Registers a callback invoked when Android delivers a new share-sheet
  /// intent (`ACTION_SEND` / `ACTION_SEND_MULTIPLE`) to the running app.
  static void setOnShareReceived(VoidCallback? callback) {
    if (!Platform.isAndroid) return;
    _onShareReceived = callback;
    _ensureHandlerInstalled();
  }

  /// Registers a callback invoked when a removable USB storage volume is
  /// ejected, unmounted, or unexpectedly removed so the active vault can lock.
  static void setOnUsbEjected(void Function(String? path)? callback) {
    if (!Platform.isAndroid) return;
    _onUsbEjected = callback;
    _ensureHandlerInstalled();
  }
}
