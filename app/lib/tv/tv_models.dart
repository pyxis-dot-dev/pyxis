import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';

/// Generates a 32-lowercase-hex direct remote profile ID matching Rust's
/// `is_valid_profile_id` requirement.
String generateDirectProfileId() {
  final rng = math.Random.secure();
  final buf = StringBuffer();
  for (var i = 0; i < 16; i++) {
    buf.write(rng.nextInt(256).toRadixString(16).padLeft(2, '0'));
  }
  return buf.toString();
}

/// Supported direct network protocols for read-only Android TV remote vaults.
enum TvRemoteProtocol {
  sftp('sftp', 'SFTP', 'SFTP', 22, 'SSH Password'),
  webdav('webdav', 'WebDAV (HTTPS)', 'WebDAV', 443, 'WebDAV Password'),
  s3('s3', 'S3-Compatible', 'S3', 443, 'S3 Secret Access Key');

  const TvRemoteProtocol(
    this.id,
    this.label,
    this.badgeLabel,
    this.defaultPort,
    this.secretLabel,
  );

  final String id;
  final String label;
  final String badgeLabel;
  final int defaultPort;
  final String secretLabel;
}

/// How transport credentials for a remote vault profile are handled on TV.
///
/// The vault passphrase itself is never stored in either mode.
enum TvCredentialMode {
  savedKeystore(
    'saved_keystore',
    'Save encrypted on this TV',
    'Saved',
    'Wrapped with Android Keystore AES-256-GCM; vault password is still asked every time.',
  ),
  askEveryTime(
    'ask_every_time',
    'Ask every time',
    'Ask every time',
    'Server credentials stay in RAM only while connected and are wiped on Lock.',
  );

  const TvCredentialMode(
    this.id,
    this.label,
    this.shortLabel,
    this.description,
  );

  final String id;
  final String label;
  final String shortLabel;
  final String description;
}

/// How much of each vault on a server is kept on the TV, encrypted.
enum TvCacheLimit {
  off('off', 'Off (RAM only)', 0),
  mb256('256m', '256 MiB', 256 * 1024 * 1024),
  mb512('512m', '512 MiB', 512 * 1024 * 1024),
  gb1('1g', '1 GiB', 1024 * 1024 * 1024);

  const TvCacheLimit(this.id, this.label, this.bytes);

  /// The choice for what is in the settings. Rust keeps at most 1 GiB of a
  /// vault if nobody chose.
  static TvCacheLimit forBytes(int? bytes) => bytes == null
      ? gb1
      : values.lastWhere((limit) => limit.bytes <= bytes, orElse: () => off);

  final String id;
  final String label;
  final int bytes;
}

/// Non-secret metadata for a saved Android TV remote pack-vault profile.
///
/// Never holds passwords, SSH private keys, or S3 secret access keys.
@immutable
class TvRemoteProfile {
  const TvRemoteProfile({
    required this.id,
    required this.label,
    required this.protocol,
    required this.host,
    this.port,
    required this.username,
    required this.remotePath,
    this.bucket,
    this.region,
    this.pinnedHostKeySha256,
    this.credentialMode = TvCredentialMode.savedKeystore,
    this.pinned = false,
  });

  final String id;
  final String label;
  final TvRemoteProtocol protocol;

  /// Hostname for SFTP, or full `https://` endpoint URL for WebDAV and S3.
  final String host;
  final int? port;

  /// Username (SFTP/WebDAV) or Access Key ID (S3).
  final String username;

  /// Remote directory path (SFTP/WebDAV) or object prefix (S3).
  final String remotePath;
  final String? bucket;
  final String? region;

  /// Pinned SHA-256 host key fingerprint for SFTP connections.
  final String? pinnedHostKeySha256;
  final TvCredentialMode credentialMode;

  /// Comes first on the Sources screen.
  final bool pinned;

  int get effectivePort => port ?? protocol.defaultPort;

  String get endpointSummary {
    switch (protocol) {
      case TvRemoteProtocol.sftp:
        final cleanPath = remotePath.startsWith('/')
            ? remotePath
            : '/$remotePath';
        return 'sftp://$host:$effectivePort$cleanPath';
      case TvRemoteProtocol.webdav:
        final base = host.endsWith('/')
            ? host.substring(0, host.length - 1)
            : host;
        if (remotePath.isEmpty || remotePath == '/') return base;
        final suffix = remotePath.startsWith('/') ? remotePath : '/$remotePath';
        return '$base$suffix';
      case TvRemoteProtocol.s3:
        final b = (bucket ?? '').trim();
        final p = remotePath.replaceAll(RegExp(r'^/+|/+$'), '');
        if (b.isEmpty) return host;
        return p.isEmpty ? 's3://$b' : 's3://$b/$p';
    }
  }

  TvRemoteProfile copyWith({
    String? id,
    String? label,
    TvRemoteProtocol? protocol,
    String? host,
    int? port,
    bool clearPort = false,
    String? username,
    String? remotePath,
    String? bucket,
    bool clearBucket = false,
    String? region,
    bool clearRegion = false,
    String? pinnedHostKeySha256,
    bool clearPinnedHostKey = false,
    TvCredentialMode? credentialMode,
    bool? pinned,
  }) {
    return TvRemoteProfile(
      id: id ?? this.id,
      label: label ?? this.label,
      protocol: protocol ?? this.protocol,
      host: host ?? this.host,
      port: clearPort ? null : (port ?? this.port),
      username: username ?? this.username,
      remotePath: remotePath ?? this.remotePath,
      bucket: clearBucket ? null : (bucket ?? this.bucket),
      region: clearRegion ? null : (region ?? this.region),
      pinnedHostKeySha256: clearPinnedHostKey
          ? null
          : (pinnedHostKeySha256 ?? this.pinnedHostKeySha256),
      credentialMode: credentialMode ?? this.credentialMode,
      pinned: pinned ?? this.pinned,
    );
  }

  FfiDirectProfile toFfi() => FfiDirectProfile(
    id: id,
    label: label,
    protocol: protocol.id,
    host: host,
    port: port,
    username: username,
    remotePath: remotePath,
    bucket: bucket,
    region: region,
    pathStyle: true,
    pinnedHostKeySha256: pinnedHostKeySha256,
    credentialMode: credentialMode.id,
    pinned: pinned,
  );

  static TvRemoteProfile fromFfi(FfiDirectProfile ffi) {
    final protocol = TvRemoteProtocol.values.firstWhere(
      (p) => p.id == ffi.protocol,
      orElse: () => TvRemoteProtocol.sftp,
    );
    final mode = TvCredentialMode.values.firstWhere(
      (m) => m.id == ffi.credentialMode,
      orElse: () => TvCredentialMode.savedKeystore,
    );
    return TvRemoteProfile(
      id: ffi.id,
      label: ffi.label,
      protocol: protocol,
      host: ffi.host,
      port: ffi.port,
      username: ffi.username,
      remotePath: ffi.remotePath,
      bucket: ffi.bucket,
      region: ffi.region,
      pinnedHostKeySha256: ffi.pinnedHostKeySha256,
      credentialMode: mode,
      pinned: ffi.pinned,
    );
  }

  @override
  String toString() =>
      'TvRemoteProfile(id: $id, label: $label, protocol: ${protocol.id}, '
      'mode: ${credentialMode.id}, pinnedKey: ${pinnedHostKeySha256 != null})';

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is TvRemoteProfile &&
        other.id == id &&
        other.label == label &&
        other.protocol == protocol &&
        other.host == host &&
        other.port == port &&
        other.username == username &&
        other.remotePath == remotePath &&
        other.bucket == bucket &&
        other.region == region &&
        other.pinnedHostKeySha256 == pinnedHostKeySha256 &&
        other.credentialMode == credentialMode &&
        other.pinned == pinned;
  }

  @override
  int get hashCode => Object.hash(
    id,
    label,
    protocol,
    host,
    port,
    username,
    remotePath,
    bucket,
    region,
    pinnedHostKeySha256,
    credentialMode,
    pinned,
  );
}

/// A read-only vault discovered on an attached removable USB drive.
@immutable
class TvUsbVault {
  const TvUsbVault({
    required this.volumeLabel,
    required this.vaultName,
    required this.vaultPath,
    required this.isPackLayout,
  });

  final String volumeLabel;
  final String vaultName;
  final String vaultPath;
  final bool isPackLayout;

  String get layoutLabel => isPackLayout ? 'Pack vault' : 'vault.pxc';

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is TvUsbVault &&
        other.volumeLabel == volumeLabel &&
        other.vaultName == vaultName &&
        other.vaultPath == vaultPath &&
        other.isPackLayout == isPackLayout;
  }

  @override
  int get hashCode =>
      Object.hash(volumeLabel, vaultName, vaultPath, isPackLayout);
}

/// Non-secret metadata for a candidate keyfile or SSH private key on USB.
@immutable
class TvUsbKeyfile {
  const TvUsbKeyfile({
    required this.volumeLabel,
    required this.fileName,
    required this.filePath,
    required this.sizeBytes,
  });

  final String volumeLabel;
  final String fileName;
  final String filePath;
  final int sizeBytes;
}

/// SFTP host-key verification prompt or mismatch refusal.
@immutable
class TvHostKeyChallenge {
  const TvHostKeyChallenge({
    required this.host,
    required this.port,
    required this.keyType,
    required this.fingerprintSha256,
    required this.isMismatch,
  });

  final String host;
  final int port;
  final String keyType;
  final String fingerprintSha256;

  /// `true` = pinned key changed (`host-key-changed` refusal, never bypassable);
  /// `false` = first-time connection (`host-key-unknown` user confirmation).
  final bool isMismatch;
}

/// Result returned from testing a remote vault connection.
@immutable
class TvConnectionTestResult {
  const TvConnectionTestResult({
    required this.ok,
    this.message,
    this.hostKeyChallenge,
  });

  const TvConnectionTestResult.success([this.message])
    : ok = true,
      hostKeyChallenge = null;

  const TvConnectionTestResult.failure(String this.message)
    : ok = false,
      hostKeyChallenge = null;

  const TvConnectionTestResult.challenge(
    TvHostKeyChallenge this.hostKeyChallenge, {
    this.message,
  }) : ok = false;

  final bool ok;
  final String? message;
  final TvHostKeyChallenge? hostKeyChallenge;
}

/// Represents the currently selected remote or USB vault being unlocked/viewed.
@immutable
class TvVaultSource {
  const TvVaultSource.remote(TvRemoteProfile this.remote) : usb = null;

  const TvVaultSource.usb(TvUsbVault this.usb) : remote = null;

  final TvRemoteProfile? remote;
  final TvUsbVault? usb;

  bool get isRemote => remote != null;
  bool get isUsb => usb != null;

  String get displayName => remote?.label ?? usb!.vaultName;

  String get badgeLabel =>
      remote != null ? remote!.protocol.badgeLabel : 'USB Read-Only';

  String get subtitle => remote != null
      ? remote!.endpointSummary
      : '${usb!.volumeLabel} · ${usb!.layoutLabel}';

  bool get requiresServerCredential =>
      remote?.credentialMode == TvCredentialMode.askEveryTime;
}

/// The same error, with a hint that fits a TV.
PyxisUiError? tvError(PyxisUiError? raw) {
  final hint = switch (raw?.code) {
    'not-enough-memory' =>
      'This Android TV device does not have enough free memory for this '
          'vault\'s Argon2 memory setting. Close other TV apps or change the '
          'vault password on a desktop using the Balanced (64 MiB) preset.',
    'unreachable' =>
      'Check your TV\'s network connection and confirm the server is online, '
          'then try again.',
    _ => null,
  };
  if (raw == null || hint == null) return raw;
  return PyxisUiError(
    code: raw.code,
    message: raw.message,
    hint: hint,
    detail: raw.detail,
  );
}

/// Validates the host/endpoint field for [protocol].
///
/// Enforces strict HTTPS for WebDAV and S3 (`http://` is always refused).
String? validateRemoteEndpoint(TvRemoteProtocol protocol, String rawHost) {
  final trimmed = rawHost.trim();
  if (trimmed.isEmpty) {
    return protocol == TvRemoteProtocol.sftp
        ? 'Enter a server hostname or IP address.'
        : 'Enter an HTTPS endpoint URL.';
  }
  if (protocol == TvRemoteProtocol.webdav || protocol == TvRemoteProtocol.s3) {
    final uri = Uri.tryParse(trimmed);
    if (uri == null || !uri.hasScheme || uri.host.isEmpty) {
      return 'Enter a valid HTTPS URL (for example https://nas.example.com).';
    }
    if (uri.scheme.toLowerCase() != 'https') {
      return 'Only HTTPS endpoints are allowed (plain HTTP is refused).';
    }
  } else {
    if (trimmed.contains('://') || trimmed.contains(' ')) {
      return 'Enter a hostname or IP address without a scheme or spaces.';
    }
  }
  return null;
}

/// Manages Android TV remote profiles, USB vaults, and ciphertext cache state.
///
/// Works in-memory by default for deterministic widget testing and binds
/// cleanly to Rust FFI callbacks when wired in production.
class TvSourcesController extends ChangeNotifier {
  TvSourcesController({
    List<TvRemoteProfile> initialRemoteProfiles = const [],
    List<TvUsbVault> initialUsbVaults = const [],
    TvCacheLimit initialCacheLimit = TvCacheLimit.gb1,
    int initialCachedCiphertextBytes = 0,
    this.onTestConnection,
    this.onCancelTest,
    this.onSaveProfile,
    this.onDeleteProfile,
    this.onClearCache,
    this.onAskForUsbAccess,
    this.onRefreshUsb,
    this.onRefreshRemoteVault,
    this.onOpenRemoteVault,
    this.onOpenUsbVault,
    this.onSetCacheLimit,
    this.onReadCachedBytes,
    this.onUpdateCredentialMode,
    this.onSetPinned,
    this.onGenerateSshKey,
    this.onStageSshKeyFile,
    this.onDiscardStagedCredential,
    this.onListUsbKeyfiles,
  }) : _remoteProfiles = List<TvRemoteProfile>.from(initialRemoteProfiles),
       _usbVaults = List<TvUsbVault>.from(initialUsbVaults),
       _cacheLimit = initialCacheLimit,
       _cachedCiphertextBytes = initialCachedCiphertextBytes;

  final Future<TvConnectionTestResult> Function(
    TvRemoteProfile profile,
    String? secret,
  )?
  onTestConnection;
  final void Function()? onCancelTest;
  final Future<void> Function(TvRemoteProfile profile, String? secret)?
  onSaveProfile;
  final Future<void> Function(String profileId)? onDeleteProfile;
  final Future<void> Function()? onClearCache;

  /// Whether USB drives can be read. If not, Android now asks for access.
  final Future<bool> Function()? onAskForUsbAccess;
  final Future<List<TvUsbVault>> Function()? onRefreshUsb;
  final Future<void> Function(TvRemoteProfile profile)? onRefreshRemoteVault;
  final Future<FfiFolderInfo?> Function(
    TvRemoteProfile profile, {
    String? serverSecret,
  })?
  onOpenRemoteVault;
  final Future<FfiFolderInfo?> Function(TvUsbVault vault)? onOpenUsbVault;
  final Future<void> Function(TvCacheLimit limit)? onSetCacheLimit;

  /// What is on the TV of all vaults on servers.
  final Future<int> Function()? onReadCachedBytes;
  final Future<void> Function(
    TvRemoteProfile profile,
    TvCredentialMode nextMode, {
    String? secret,
  })?
  onUpdateCredentialMode;
  final Future<void> Function(String profileId, bool pinned)? onSetPinned;
  final Future<String> Function(String profileId)? onGenerateSshKey;
  final Future<String> Function(
    String profileId,
    String filePath, {
    String? passphrase,
  })?
  onStageSshKeyFile;
  final void Function(String profileId)? onDiscardStagedCredential;
  final Future<List<TvUsbKeyfile>> Function()? onListUsbKeyfiles;

  final List<TvRemoteProfile> _remoteProfiles;
  List<TvUsbVault> _usbVaults;
  TvCacheLimit _cacheLimit;
  int _cachedCiphertextBytes;
  String? _cacheProblem;
  bool _scanningUsb = false;
  bool _askedForUsbAccess = false;
  bool _refreshingRemote = false;
  String? _notice;
  TvVaultSource? _activeSource;

  List<TvRemoteProfile> get remoteProfiles =>
      List<TvRemoteProfile>.unmodifiable(_remoteProfiles);
  List<TvUsbVault> get usbVaults => List<TvUsbVault>.unmodifiable(_usbVaults);
  TvCacheLimit get cacheLimit => _cacheLimit;
  int get cachedCiphertextBytes => _cachedCiphertextBytes;

  /// Why the last change to what is kept on the TV did not work.
  String? get cacheProblem => _cacheProblem;
  bool get scanningUsb => _scanningUsb;
  bool get refreshingRemote => _refreshingRemote;
  String? get notice => _notice;
  TvVaultSource? get activeSource => _activeSource;

  TvRemoteProfile? profileById(String id) {
    for (final profile in _remoteProfiles) {
      if (profile.id == id) return profile;
    }
    return null;
  }

  void setActiveSource(TvVaultSource? source) {
    _activeSource = source;
    notifyListeners();
  }

  void replaceRemoteProfiles(List<TvRemoteProfile> profiles) {
    _remoteProfiles
      ..clear()
      ..addAll(profiles);
    notifyListeners();
  }

  /// The order of the list from Rust.
  void _sortProfiles() {
    _remoteProfiles.sort((a, b) {
      if (a.pinned != b.pinned) return a.pinned ? -1 : 1;
      return a.label.toLowerCase().compareTo(b.label.toLowerCase());
    });
  }

  void clearNotice() {
    if (_notice != null) {
      _notice = null;
      notifyListeners();
    }
  }

  Future<TvConnectionTestResult> testConnection(
    TvRemoteProfile profile, {
    String? secret,
  }) async {
    final endpointError = validateRemoteEndpoint(
      profile.protocol,
      profile.host,
    );
    if (endpointError != null) {
      return TvConnectionTestResult.failure(endpointError);
    }
    if (onTestConnection != null) {
      return onTestConnection!(profile, secret);
    }
    return const TvConnectionTestResult.success('Connection verified.');
  }

  /// Ends the running [testConnection], which fails with "cancelled".
  void cancelTest() => onCancelTest?.call();

  /// Generates an ECDSA P-384 SSH keypair inside Rust, staging the private key
  /// in Rust RAM for [profileId] and returning ONLY the OpenSSH public key line.
  Future<String> generateSshKey(String profileId) async {
    if (onGenerateSshKey != null) {
      return onGenerateSshKey!(profileId);
    }
    return 'ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhInMemoryTestTvPublicKey pyxis-tv';
  }

  /// Loads an SSH private key file from USB directly inside Rust, staging it
  /// in RAM for [profileId] and returning a non-secret summary.
  Future<String> stageSshKeyFile(
    String profileId,
    String filePath, {
    String? passphrase,
  }) async {
    if (onStageSshKeyFile != null) {
      return onStageSshKeyFile!(profileId, filePath, passphrase: passphrase);
    }
    return 'ssh-ed25519 SHA256:TestUsbKeyFingerprint';
  }

  /// Discards any unsaved RAM-staged SSH key or credential for [profileId].
  void discardStagedCredential(String profileId) {
    onDiscardStagedCredential?.call(profileId);
  }

  /// Lists candidate key files on attached USB drives (metadata only).
  Future<List<TvUsbKeyfile>> listUsbKeyfiles() async {
    if (!await _mayReadUsb()) {
      throw const FfiError(
        code: 'permission-denied',
        message: 'Pyxis TV may not read USB drives yet.',
        hint: 'Allow it to manage all files, then try again.',
        detail: '',
      );
    }
    if (onListUsbKeyfiles != null) {
      return onListUsbKeyfiles!();
    }
    return const [];
  }

  Future<void> saveProfile(
    TvRemoteProfile profile, {
    String? secret,
  }) async {
    final effectiveSecret =
        profile.credentialMode == TvCredentialMode.savedKeystore
        ? secret
        : null;
    if (onSaveProfile != null) {
      await onSaveProfile!(profile, effectiveSecret);
    }
    final idx = _remoteProfiles.indexWhere((p) => p.id == profile.id);
    if (idx >= 0) {
      _remoteProfiles[idx] = profile;
    } else {
      _remoteProfiles.add(profile);
    }
    _sortProfiles();
    _notice = 'Saved "${profile.label}".';
    notifyListeners();
  }

  Future<void> deleteProfile(String profileId) async {
    if (onDeleteProfile != null) {
      await onDeleteProfile!(profileId);
    }
    _remoteProfiles.removeWhere((p) => p.id == profileId);
    if (_activeSource?.remote?.id == profileId) {
      _activeSource = null;
    }
    _notice = 'Removed remote vault profile.';
    notifyListeners();
  }

  Future<void> setProfilePinned(String profileId, bool pinned) async {
    if (onSetPinned != null) {
      await onSetPinned!(profileId, pinned);
    }
    final idx = _remoteProfiles.indexWhere((p) => p.id == profileId);
    if (idx < 0) return;
    _remoteProfiles[idx] = _remoteProfiles[idx].copyWith(pinned: pinned);
    _sortProfiles();
    notifyListeners();
  }

  /// What the header of a USB vault says. Nothing is decrypted or written.
  Future<FfiFolderInfo?> usbVaultInfo(TvUsbVault vault) async =>
      onOpenUsbVault?.call(vault);

  Future<void> updateProfileCredentialMode(
    String profileId,
    TvCredentialMode nextMode, {
    String? secret,
  }) async {
    final idx = _remoteProfiles.indexWhere((p) => p.id == profileId);
    if (idx < 0) return;
    final current = _remoteProfiles[idx];
    if (current.credentialMode == nextMode) return;
    if (onUpdateCredentialMode != null) {
      await onUpdateCredentialMode!(current, nextMode, secret: secret);
    }
    final updated = current.copyWith(credentialMode: nextMode);
    _remoteProfiles[idx] = updated;
    if (_activeSource?.remote?.id == profileId) {
      _activeSource = TvVaultSource.remote(updated);
    }
    _notice = nextMode == TvCredentialMode.askEveryTime
        ? 'Cleared saved server credentials for "${updated.label}".'
        : 'Credential mode updated for "${updated.label}".';
    notifyListeners();
  }

  Future<void> setCacheLimit(TvCacheLimit limit) async {
    if (_cacheLimit == limit) return;
    await _changeCache(() async {
      await onSetCacheLimit?.call(limit);
      _cacheLimit = limit;
      if (limit == TvCacheLimit.off) _cachedCiphertextBytes = 0;
    });
  }

  /// Deletes what is kept of all vaults, whether one is open or not.
  Future<void> clearCache() => _changeCache(() async {
    await onClearCache?.call();
    _cachedCiphertextBytes = 0;
  });

  Future<void> refreshCachedBytes() => _changeCache(() async {});

  Future<void> _changeCache(Future<void> Function() change) async {
    _cacheProblem = null;
    try {
      await change();
    } catch (e) {
      _cacheProblem = PyxisUiError.from(e).toString();
    }
    try {
      _cachedCiphertextBytes =
          await onReadCachedBytes?.call() ?? _cachedCiphertextBytes;
    } catch (e) {
      _cacheProblem ??= PyxisUiError.from(e).toString();
    }
    notifyListeners();
  }

  Future<bool> _mayReadUsb() async => await onAskForUsbAccess?.call() ?? true;

  /// Looks for USB drives because the viewer wants to, so Android may ask for
  /// access first. That takes the viewer to another screen.
  Future<void> scanUsb() async {
    if (_scanningUsb) return;
    if (await _mayReadUsb()) return refreshUsb();
    _askedForUsbAccess = true;
    _notice =
        'To find vaults on USB drives, allow Pyxis TV to manage all files, '
        'then choose Scan USB again.';
    notifyListeners();
  }

  /// The viewer is back in the app, maybe from being asked for access.
  void onResumed() {
    if (!_askedForUsbAccess) return;
    _askedForUsbAccess = false;
    unawaited(refreshUsb());
  }

  Future<void> refreshUsb() async {
    if (_scanningUsb) return;
    _scanningUsb = true;
    notifyListeners();
    try {
      if (onRefreshUsb != null) {
        _usbVaults = List<TvUsbVault>.from(await onRefreshUsb!());
      }
      _notice = _usbVaults.isEmpty
          ? 'No USB vaults detected.'
          : 'Found ${_usbVaults.length} USB vault${_usbVaults.length == 1 ? '' : 's'}.';
    } finally {
      _scanningUsb = false;
      notifyListeners();
    }
  }

  Future<void> refreshRemoteVault(TvRemoteProfile profile) async {
    if (_refreshingRemote) return;
    _refreshingRemote = true;
    notifyListeners();
    try {
      if (onRefreshRemoteVault != null) {
        await onRefreshRemoteVault!(profile);
      }
      _notice = 'Checked "${profile.label}" for changes.';
    } finally {
      _refreshingRemote = false;
      notifyListeners();
    }
  }
}
