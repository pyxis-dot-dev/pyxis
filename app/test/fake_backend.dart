import 'dart:async';
import 'dart:typed_data';

import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/backend.dart';

/// Pure-Dart fake [PyxisBackend] for fast, deterministic Flutter widget tests.
class FakePyxisBackend implements PyxisBackend {
  FakePyxisBackend({
    this.platform = 'desktop',
    this.quickUnlockSupported = false,
    this.lastVault,
    List<FfiEntryInfo>? initialEntries,
    List<String>? initialFolders,
  }) : entries = List<FfiEntryInfo>.from(initialEntries ?? const []),
       folders = List<String>.from(initialFolders ?? const []);

  final String platform;
  final bool quickUnlockSupported;
  final StreamController<PyxisEvent> events = StreamController<PyxisEvent>.broadcast();

  FfiLastVault? lastVault;
  String? selectedPath;
  String? password = 'correct-horse-battery';
  bool unlocked = false;
  bool readOnly = false;
  String? vaultWarning;
  int recoverIntoDirCalls = 0;
  String? lastRecoverSource;
  String? lastRecoverDest;
  bool? lastRecoverIncludePartial;
  FfiError? recoverIntoDirError;
  Future<FfiSalvageView> Function({
    required String source,
    required String dest,
    required bool includePartial,
  })? onRecoverContainerIntoDir;
  List<FfiEntryInfo> entries;
  List<String> folders;

  /// The list of vaults. [lastVault] is on it too.
  List<FfiVaultItem> vaults = [];

  /// Of the list. It has none if this is null.
  String? listPassword;
  bool listLocked = false;
  bool lockListWithVault = false;
  int listLookups = 0;

  /// What the next [addExistingVault] and [locateVault] pick.
  String? nextPickedVault = '/mnt/stick/Picked';
  FfiError? deleteVaultError;
  bool deletedFolderGone = true;
  final List<String> deleted = [];
  FfiQuickStatus? fakeListQuickStatus;
  FfiQuickStatus? fakeQuickStatus;
  FfiError? nextError;
  int lockCalls = 0;
  int quickLockCalls = 0;
  int cancelCalls = 0;
  bool operationRunning = false;
  int growCalls = 0;
  int saveSettingsCalls = 0;
  bool throwOnLock = false;
  bool requiresKeyfile = false;
  bool hasRecoveryKey = false;
  bool memoryLocked = true;
  String? activeRecoveryKey;
  String? pendingKeyfile;
  String? activeKeyfile;
  String nextPickedKeyfileName = 'usb.key';
  String nextGeneratedKeyfileName = 'vault.key';
  int recoveryGenerateCount = 0;

  FfiSettingsView _settings = FfiSettingsView(
    autoLockMinutes: 15,
    lockWhenHidden: false,
    playbackKeepsUnlocked: true,
    rememberLastVault: true,
    lastVault: null,
    wipeAfterImport: false,
    containerGrow: 'ask',
    deleteAfterImport: false,
    deleteForGood: false,
    autoLockChoices: Uint32List.fromList([0, 1, 5, 15, 30]),
    notice: null,
    themeMode: 'dark',
    darkSurface: 'midnight',
    lightSurface: 'daylight',
    accentPreset: 'blue',
    uiDensity: 'comfortable',
    textScale: 'normal',
    reducedMotion: false,
  );

  @override
  PyxisHandle? get rawHandle => null;

  @override
  Stream<PyxisEvent> subscribeEvents() => events.stream;

  @override
  FfiAppInfo appInfo() => FfiAppInfo(
    version: '0.1.0',
    git: 'test123',
    license: 'MIT OR Apache-2.0',
    minPasswordChars: BigInt.from(8),
    configFile: '/tmp/settings.json',
  );

  @override
  FfiPlatformInfo platformInfo() => FfiPlatformInfo(
    platform: platform,
    folderPicker: platform == 'desktop',
    addFolder: true,
    dropImport: platform == 'desktop',
    export_: platform == 'desktop',
    wipeOriginals: platform == 'desktop',
    deleteOriginals: platform == 'android',
    alwaysLockInBackground: platform == 'android',
    saveToDevice: platform == 'android',
    vaultsAnywhere: true,
    quickUnlock: quickUnlockSupported,
  );

  @override
  FfiStrengthChoices kdfPresets() => const FfiStrengthChoices(
    presets: [
      FfiPresetView(
        id: 'low',
        label: 'Low',
        memoryMib: 16,
        iterations: 2,
        parallelism: 1,
        warning: 'Low uses little memory.',
        memoryWarning: null,
      ),
      FfiPresetView(
        id: 'balanced',
        label: 'Balanced',
        memoryMib: 64,
        iterations: 3,
        parallelism: 1,
        warning: null,
        memoryWarning: null,
      ),
      FfiPresetView(
        id: 'high',
        label: 'High',
        memoryMib: 256,
        iterations: 3,
        parallelism: 1,
        warning: null,
        memoryWarning: null,
      ),
    ],
    defaultPreset: 'balanced',
  );

  @override
  Future<List<FfiEstimate>> kdfBenchmark() async => [
    FfiEstimate(id: 'low', millis: BigInt.from(50)),
    FfiEstimate(id: 'balanced', millis: BigInt.from(400)),
    FfiEstimate(id: 'high', millis: BigInt.from(1600)),
  ];

  @override
  FfiSettingsView getSettings() => FfiSettingsView(
    autoLockMinutes: _settings.autoLockMinutes,
    lockWhenHidden: _settings.lockWhenHidden,
    playbackKeepsUnlocked: _settings.playbackKeepsUnlocked,
    remoteCacheLimit: remoteCacheLimitBytes == null
        ? null
        : BigInt.from(remoteCacheLimitBytes!),
    rememberLastVault: _settings.rememberLastVault,
    lastVault: lastVault,
    wipeAfterImport: _settings.wipeAfterImport,
    containerGrow: _settings.containerGrow,
    deleteAfterImport: _settings.deleteAfterImport,
    deleteForGood: _settings.deleteForGood,
    themeMode: _settings.themeMode,
    darkSurface: _settings.darkSurface,
    lightSurface: _settings.lightSurface,
    accentPreset: _settings.accentPreset,
    customAccentHex: _settings.customAccentHex,
    uiDensity: _settings.uiDensity,
    textScale: _settings.textScale,
    reducedMotion: _settings.reducedMotion,
    autoLockChoices: _settings.autoLockChoices,
    notice: _settings.notice,
  );

  @override
  Future<FfiSettingsView> saveSettings(FfiSettingsInput input) async {
    saveSettingsCalls++;
    _settings = FfiSettingsView(
      autoLockMinutes: input.autoLockMinutes,
      lockWhenHidden: input.lockWhenHidden,
      playbackKeepsUnlocked: input.playbackKeepsUnlocked,
      rememberLastVault: input.rememberLastVault,
      lastVault: input.rememberLastVault ? lastVault : null,
      wipeAfterImport: input.wipeAfterImport ?? _settings.wipeAfterImport,
      containerGrow: input.containerGrow ?? _settings.containerGrow,
      deleteAfterImport: input.deleteAfterImport ?? _settings.deleteAfterImport,
      deleteForGood: input.deleteForGood ?? _settings.deleteForGood,
      themeMode: input.themeMode ?? _settings.themeMode,
      darkSurface: input.darkSurface ?? _settings.darkSurface,
      lightSurface: input.lightSurface ?? _settings.lightSurface,
      accentPreset: input.accentPreset ?? _settings.accentPreset,
      customAccentHex: input.customAccentHex == null
          ? _settings.customAccentHex
          : (input.customAccentHex!.isEmpty ? null : input.customAccentHex),
      uiDensity: input.uiDensity ?? _settings.uiDensity,
      textScale: input.textScale ?? _settings.textScale,
      reducedMotion: input.reducedMotion ?? _settings.reducedMotion,
      autoLockChoices: _settings.autoLockChoices,
      notice: null,
    );
    return getSettings();
  }

  @override
  Future<FfiFolderInfo?> pickFolder() async {
    if (platform == 'android') {
      throw const FfiError(
        code: 'not-on-this-device',
        message: "On Android, vaults are kept inside Pyxis itself; you can't choose a folder.",
        hint: '',
        detail: '',
      );
    }
    selectedPath = '/tmp/new-vault';
    return const FfiFolderInfo(
      path: '/tmp/new-vault',
      kind: 'empty',
      requiresKeyfile: false,
      hasRecoveryKey: false,
      remote: false,
    );
  }

  @override
  Future<FfiFolderInfo?> pickVault() async {
    selectedPath = '/tmp/my-vault';
    return FfiFolderInfo(
      path: '/tmp/my-vault',
      kind: 'vault',
      requiresKeyfile: requiresKeyfile,
      hasRecoveryKey: hasRecoveryKey,
      remote: false,
    );
  }

  @override
  Future<FfiFolderInfo> selectFolderPath(String path) async {
    selectedPath = path;
    return FfiFolderInfo(
      path: path,
      kind: 'vault',
      requiresKeyfile: requiresKeyfile,
      hasRecoveryKey: hasRecoveryKey,
      remote: false,
    );
  }

  @override
  Future<FfiFolderInfo> openKnownVault(String path) async {
    selectedPath = path;
    if (path == remotePath) return remoteFolder;
    return FfiFolderInfo(
      path: path,
      kind: 'vault',
      requiresKeyfile: requiresKeyfile,
      hasRecoveryKey: hasRecoveryKey,
      remote: false,
    );
  }

  static FfiVaultItem vaultItem(
    String id, {
    String? name,
    String? place,
    String kind = 'folder',
    bool missing = false,
    bool pinned = false,
    bool last = false,
    bool synced = false,
    bool requiresKeyfile = false,
  }) {
    final folder = id.split('/').last;
    return FfiVaultItem(
      id: id,
      name: name ?? folder,
      folderName: folder,
      place: place ?? id,
      kind: kind,
      missing: missing,
      pinned: pinned,
      last: last,
      synced: synced,
      requiresKeyfile: requiresKeyfile,
      quickUnlock: false,
    );
  }

  static FfiVaultItem _changed(
    FfiVaultItem v, {
    String? id,
    String? name,
    bool? missing,
    bool? pinned,
  }) => FfiVaultItem(
    id: id ?? v.id,
    name: name ?? v.name,
    folderName: (id ?? v.id).split('/').last,
    place: id ?? v.place,
    kind: v.kind,
    missing: missing ?? v.missing,
    pinned: pinned ?? v.pinned,
    last: v.last,
    synced: v.synced,
    requiresKeyfile: v.requiresKeyfile,
    quickUnlock: v.quickUnlock,
  );

  static FfiError _error(String code, String message) =>
      FfiError(code: code, message: message, hint: '', detail: '');

  void _checkListOpen() {
    if (listLocked) throw _error('other', 'Unlock the list of vaults first.');
  }

  void _change(String id, FfiVaultItem Function(FfiVaultItem) to) {
    _checkListOpen();
    vaults = [for (final v in vaults) v.id == id ? to(v) : v];
  }

  @override
  Future<FfiVaultList> listVaults() async {
    listLookups++;
    final last = lastVault;
    return FfiVaultList(
      state: listPassword == null
          ? 'off'
          : listLocked
          ? 'locked'
          : 'unlocked',
      lockWithVault: lockListWithVault,
      vaults: listLocked
          ? const []
          : [
              if (last != null && !vaults.any((v) => v.id == last.path))
                vaultItem(last.path, name: last.name, last: true),
              ...vaults,
            ],
    );
  }

  @override
  Future<String?> addExistingVault() async {
    final picked = nextPickedVault;
    return picked == null ? null : addVaultPath(picked);
  }

  @override
  Future<String> addVaultPath(String path) async {
    _checkListOpen();
    if (path.endsWith('.txt')) {
      throw _error('not-a-vault', "That folder isn't a vault.");
    }
    if (!vaults.any((v) => v.id == path)) vaults = [vaultItem(path), ...vaults];
    return path;
  }

  @override
  Future<void> forgetVault(String id) async {
    _checkListOpen();
    forgotten.add(id);
    if (lastVault?.path == id) lastVault = null;
    vaults = vaults.where((v) => v.id != id).toList();
  }

  @override
  Future<void> forgetAllVaults() async {
    _checkListOpen();
    lastVault = null;
    vaults = [];
  }

  @override
  Future<String?> locateVault(String id) async {
    final picked = nextPickedVault;
    if (picked != null) {
      _change(id, (v) => _changed(v, id: picked, missing: false));
    }
    return picked;
  }

  @override
  Future<void> pinVault(String id, {required bool pinned}) async {
    _change(id, (v) => _changed(v, pinned: pinned));
  }

  @override
  Future<void> setVaultLabel(String id, String label) async {
    _change(
      id,
      (v) => _changed(v, name: label.isEmpty ? v.folderName : label),
    );
  }

  @override
  Future<bool> deleteVault(String id, {required String folderName}) async {
    _checkListOpen();
    if (deleteVaultError != null) throw deleteVaultError!;
    if (id.split('/').last != folderName) {
      throw _error('invalid-input', 'Nothing was deleted.');
    }
    deleted.add(id);
    vaults = vaults.where((v) => v.id != id).toList();
    return deletedFolderGone;
  }

  @override
  Future<void> listLockEnable(String password) async {
    listPassword = password;
  }

  @override
  Future<void> listLockUnlock(String password) async {
    if (password != listPassword) {
      throw _error('wrong-password', 'Wrong password for the list of vaults.');
    }
    listLocked = false;
  }

  @override
  Future<void> listLockNow() async => listLocked = listPassword != null;

  @override
  Future<void> listLockChangePassword({
    required String old,
    required String new_,
  }) async {
    if (old != listPassword) {
      throw _error('wrong-password', 'Wrong password for the list of vaults.');
    }
    listPassword = new_;
  }

  @override
  Future<void> listLockDisable() async {
    _checkListOpen();
    listPassword = null;
  }

  @override
  Future<void> listLockReset() async {
    listPassword = null;
    listLocked = false;
    lastVault = null;
    vaults = [];
  }

  @override
  Future<void> listLockSetWithVault({required bool enabled}) async {
    lockListWithVault = enabled;
  }

  @override
  Future<FfiQuickStatus> listQuickStatus() async =>
      fakeListQuickStatus ??
      const FfiQuickStatus(
        enabled: false,
        allowed: false,
        autoPrompt: false,
        message: '',
      );

  @override
  Future<void> listQuickEnable(String password) async {
    if (password != listPassword) {
      throw _error('wrong-password', 'Wrong password for the list of vaults.');
    }
    fakeListQuickStatus = const FfiQuickStatus(
      enabled: true,
      allowed: true,
      autoPrompt: true,
      message: 'Quick unlock is on.',
    );
  }

  @override
  Future<void> listQuickUnlock() async => listLocked = false;

  @override
  Future<void> listQuickDisable() async => fakeListQuickStatus = null;

  @override
  Future<FfiFolderInfo> mobileChooseVault({
    required String name,
    required bool create,
    String? place,
  }) async {
    if (place != null && place != 'app' && place != 'default' && place != 'pick') {
      throw const FfiError(
        code: 'other',
        message: "That place isn't one of the choices.",
        hint: '',
        detail: '',
      );
    }
    selectedPath = place == 'app' ? '/data/vaults/$name' : '/storage/emulated/0/Documents/Pyxis/$name';
    return FfiFolderInfo(
      path: selectedPath!,
      kind: create ? 'empty' : 'vault',
      requiresKeyfile: false,
      hasRecoveryKey: false,
      remote: false,
    );
  }

  static const remotePath = '/data/remote/00ff';

  /// The vault in another app that is open, or that can be chosen.
  FfiRemoteDetails? remote;

  /// Pyxis is only allowed to read it.
  bool remoteReadOnly = true;
  int refreshCalls = 0;
  int interruptCalls = 0;
  final List<String> forgotten = [];

  /// What [pickRemoteVault] and [refreshRemote] wait for.
  Future<void>? remoteAnswer;

  FfiFolderInfo get remoteFolder => FfiFolderInfo(
    path: remote!.name,
    kind: 'vault',
    requiresKeyfile: false,
    hasRecoveryKey: hasRecoveryKey,
    remote: true,
  );

  Future<void> _askRemote() async {
    await remoteAnswer;
    final err = nextError;
    nextError = null;
    if (err != null) throw err;
  }

  /// Saved direct remote vault profiles (Android TV).
  final List<FfiDirectProfile> directProfiles = [];
  int? remoteCacheLimitBytes;
  int unlockReadonlyCalls = 0;

  @override
  Future<int> remoteCachedBytes() async => cachedBytesOfAll;
  int cachedBytesOfAll = 0;

  @override
  Future<void> clearAllRemoteCaches() async => cachedBytesOfAll = 0;

  @override
  Future<void> setRemoteCacheLimit(int? limitBytes) async {
    if (limitBytes == 0) cachedBytesOfAll = 0;
    remoteCacheLimitBytes = limitBytes;
    if (limitBytes == 0 && remote != null) {
      remote = FfiRemoteDetails(
        name: remote!.name,
        cachedBytes: BigInt.zero,
        needsPermission: remoteReadOnly,
      );
    }
  }

  @override
  Future<List<FfiDirectProfile>> directRemoteList() async =>
      List<FfiDirectProfile>.unmodifiable(directProfiles);

  @override
  Future<FfiDirectTestResult> directRemoteTest({
    required FfiDirectProfile profile,
    String? credential,
  }) async {
    await _askRemote();
    return const FfiDirectTestResult(
      ok: true,
      message: 'Connection verified.',
      hostKeyChallenge: null,
    );
  }

  @override
  Future<FfiDirectProfile> directRemoteSave({
    required FfiDirectProfile profile,
    String? credential,
  }) async {
    await _askRemote();
    final idx = directProfiles.indexWhere((p) => p.id == profile.id);
    if (idx >= 0) {
      directProfiles[idx] = profile;
    } else {
      directProfiles.add(profile);
    }
    return profile;
  }

  @override
  Future<void> directRemoteDelete(String profileId) async {
    directProfiles.removeWhere((p) => p.id == profileId);
  }

  @override
  Future<FfiDirectProfile> directRemoteSetCredentialMode({
    required String profileId,
    required String mode,
    String? credential,
  }) async {
    final idx = directProfiles.indexWhere((p) => p.id == profileId);
    if (idx < 0) {
      throw const FfiError(
        code: 'not-found',
        message: 'Remote profile not found.',
        hint: '',
        detail: '',
      );
    }
    final old = directProfiles[idx];
    final updated = FfiDirectProfile(
      id: old.id,
      label: old.label,
      protocol: old.protocol,
      host: old.host,
      port: old.port,
      username: old.username,
      remotePath: old.remotePath,
      bucket: old.bucket,
      region: old.region,
      pathStyle: old.pathStyle,
      pinnedHostKeySha256: old.pinnedHostKeySha256,
      credentialMode: mode,
      pinned: old.pinned,
    );
    directProfiles[idx] = updated;
    return updated;
  }

  @override
  Future<FfiDirectProfile> directRemoteSetPinned({
    required String profileId,
    required bool pinned,
  }) async {
    final idx = directProfiles.indexWhere((p) => p.id == profileId);
    final old = directProfiles[idx];
    final updated = FfiDirectProfile(
      id: old.id,
      label: old.label,
      protocol: old.protocol,
      host: old.host,
      port: old.port,
      username: old.username,
      remotePath: old.remotePath,
      bucket: old.bucket,
      region: old.region,
      pathStyle: old.pathStyle,
      pinnedHostKeySha256: old.pinnedHostKeySha256,
      credentialMode: old.credentialMode,
      pinned: pinned,
    );
    directProfiles[idx] = updated;
    return updated;
  }

  @override
  Future<FfiFolderInfo> directRemoteSelect({
    required String profileId,
    String? serverCredential,
  }) async {
    await _askRemote();
    final p = directProfiles.firstWhere(
      (item) => item.id == profileId,
      orElse: () => throw const FfiError(
        code: 'not-found',
        message: 'Remote profile not found.',
        hint: '',
        detail: '',
      ),
    );
    selectedPath = '/data/remote/${p.id}';
    remote = FfiRemoteDetails(
      name: p.label,
      cachedBytes: BigInt.zero,
      needsPermission: remoteReadOnly,
    );
    return FfiFolderInfo(
      path: p.label,
      kind: 'vault',
      requiresKeyfile: requiresKeyfile,
      hasRecoveryKey: hasRecoveryKey,
      remote: true,
    );
  }

  @override
  Future<String> directRemoteGenerateSshKey(String profileId) async =>
      'ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhFakeTvKeyForWidgetTestsOnly pyxis-tv';

  @override
  Future<String> directRemoteStageSshKeyFile({
    required String profileId,
    required String path,
    String? passphrase,
  }) async => 'ssh-ed25519 SHA256:FakeUsbKeyFingerprint';

  @override
  void directRemoteDiscardStagedCredential(String profileId) {}

  @override
  Future<FfiFolderInfo?> pickRemoteVault() async {
    await _askRemote();
    return remote == null ? null : remoteFolder;
  }

  @override
  Future<void> refreshRemote() async {
    refreshCalls++;
    await _askRemote();
  }

  @override
  Future<FfiRemoteDetails?> remoteDetails() async => remote;

  @override
  Future<void> clearRemoteCache() async {
    remote = FfiRemoteDetails(
      name: remote!.name,
      cachedBytes: BigInt.zero,
      needsPermission: remoteReadOnly,
    );
  }

  @override
  void interruptRemote() => interruptCalls++;

  @override
  Future<FfiMoveResult?> moveVault(String id) async =>
      const FfiMoveResult(path: '/sdcard/Pyxis/Photos', place: 'Device storage', oldLeft: false);

  /// The page size and count [createVault] was asked for last.
  (int?, int?)? createdPages;

  @override
  Future<void> createVault({
    required String password,
    String? algorithm,
    String? strength,
    int? pageSize,
    int? pageCount,
  }) async {
    if (nextError != null) {
      final err = nextError!;
      nextError = null;
      throw err;
    }
    if (algorithm != null &&
        algorithm != 'xchacha20poly1305' &&
        algorithm != 'aes256gcm') {
      throw FfiError(
        code: 'invalid-input',
        message: 'Unknown encryption algorithm: $algorithm',
        hint: '',
        detail: '',
      );
    }
    this.password = password;
    createdPages = (pageSize, pageCount);
    if (pendingKeyfile != null) {
      requiresKeyfile = true;
      activeKeyfile = pendingKeyfile;
      pendingKeyfile = null;
    } else {
      requiresKeyfile = false;
      activeKeyfile = null;
    }
    unlocked = true;
  }

  // ---- Vaults for a synced folder ----

  /// Set while the open vault is one for a synced folder.
  FfiSyncStatus? fakeSync;

  /// What [createSyncedVault] was asked for: `hideUsed`, `large`.
  final List<(bool, bool)> createSyncedCalls = [];

  /// What [convertVault] was asked for: destination, password, `toSynced`,
  /// `hideUsed`, `large`.
  final List<(String, String, bool, bool, bool)> convertCalls = [];

  /// [convertVault] is not done before this is.
  Future<void>? convertAnswer;

  @override
  Future<void> createSyncedVault({
    required String password,
    required bool hideUsed,
    required bool large,
    String? algorithm,
    String? strength,
  }) async {
    await createVault(
      password: password,
      algorithm: algorithm,
      strength: strength,
    );
    createSyncedCalls.add((hideUsed, large));
    fakeSync = FfiSyncStatus(
      unread: BigInt.zero,
      others: BigInt.zero,
      missing: const [],
      bothKept: const [],
    );
  }

  @override
  Future<FfiSyncStatus?> syncStatus() async => fakeSync;

  FfiCleanupDetails? fakeCleanup;

  /// What [cleanUp] was asked for: `dropUnread`.
  final List<bool> cleanUpCalls = [];

  @override
  Future<FfiCleanupDetails?> cleanupDetails() async => fakeCleanup;

  @override
  Future<void> cleanUp({required bool dropUnread}) async {
    cleanUpCalls.add(dropUnread);
    fakeCleanup = null;
  }

  @override
  Future<void> convertVault({
    required String dest,
    required String password,
    required bool toSynced,
    required bool hideUsed,
    required bool large,
  }) async {
    if (nextError != null) {
      final err = nextError!;
      nextError = null;
      throw err;
    }
    convertCalls.add((dest, password, toSynced, hideUsed, large));
    await convertAnswer;
  }

  @override
  Future<void> unlock(String password) async {
    if (nextError != null) {
      final err = nextError!;
      nextError = null;
      throw err;
    }
    if (requiresKeyfile && pendingKeyfile == null) {
      throw const FfiError(
        code: 'keyfile-required',
        message: 'This vault requires a keyfile as well as its password.',
        hint: 'Pick the keyfile and try again.',
        detail: '',
      );
    }
    if (password != this.password ||
        (requiresKeyfile && activeKeyfile != null && pendingKeyfile != activeKeyfile)) {
      throw const FfiError(
        code: 'wrong-password',
        message: 'Wrong password.',
        hint: 'Check Caps Lock and try again.',
        detail: '',
      );
    }
    pendingKeyfile = null;
    unlocked = true;
  }

  @override
  Future<void> unlockReadonly(String password) async {
    unlockReadonlyCalls++;
    await unlock(password);
  }

  /// The password verified against the read-only copy (F9), if any.
  String? verifiedPassword;

  @override
  Future<void> verifyPasswordReadonly(String password) async {
    verifiedPassword = null;
    if (password != this.password) {
      throw const FfiError(
        code: 'wrong-password',
        message: 'Wrong password.',
        hint: 'Check Caps Lock and try again.',
        detail: '',
      );
    }
    verifiedPassword = password;
  }

  @override
  Future<void> unlockVerified(String writablePath) async {
    if (verifiedPassword == null) {
      throw const FfiError(
        code: 'error',
        message: 'Type the password again.',
        hint: '',
        detail: '',
      );
    }
    verifiedPassword = null;
    unlocked = true;
  }

  @override
  void forgetVerified() => verifiedPassword = null;

  @override
  Future<void> lock() async {
    lockCalls++;
    unlocked = false;
    discOpen = false;
    if (throwOnLock) {
      throw const FfiError(
        code: 'other',
        message: 'Simulated lock error.',
        hint: '',
        detail: '',
      );
    }
  }

  @override
  void cancelOperation() {
    cancelCalls++;
  }

  @override
  bool isOperationRunning() => operationRunning;

  @override
  Future<FfiVaultInfo> vaultInfo() async => FfiVaultInfo(
    algorithm: 'XChaCha20-Poly1305',
    algorithmId: 1,
    readOnly: readOnly || (remote != null && remoteReadOnly),
    remote: remote != null,
    warning: vaultWarning,
    reservedBytes: BigInt.from(16 * 1024 * 1024),
    pageSize: 65536,
    pageCount: 256,
    freePages: 200,
    payloadPerPage: 65472,
    features: FfiVaultFeatures(
      rename: !readOnly,
      moveCopy: !readOnly,
      folders: !readOnly,
      tags: !readOnly,
      rekey: !readOnly && fakeSync == null,
      grow: !readOnly && fakeSync == null,
      import_: !readOnly,
      delete: !readOnly,
      export_: true,
    ),
  );

  /// [listEntries] is not done before this is.
  Future<void>? listAnswer;

  @override
  Future<FfiEntryList> listEntries() async {
    await listAnswer;
    final tagCounts = <String, int>{};
    for (final e in entries) {
      for (final t in e.tags) {
        tagCounts[t] = (tagCounts[t] ?? 0) + 1;
      }
    }
    return FfiEntryList(
      entries: List<FfiEntryInfo>.from(entries),
      folders: List<String>.from(folders),
      tags: tagCounts.entries
          .map((kv) => FfiTagCount(name: kv.key, count: BigInt.from(kv.value)))
          .toList(),
      tagsReadOnly: readOnly,
    );
  }

  @override
  Future<MediaBytes> getThumbnail(String id) async =>
      MediaBytes(bytes: Uint8List(0), mime: 'image/png');

  @override
  Future<MediaBytes> getImage(String id) async =>
      MediaBytes(bytes: Uint8List(0), mime: 'image/png');

  @override

  @override
  Future<String?> videoProblem(String id) async => null;

  @override
  Future<void> saveVideoThumb(String id, Uint8List bytes) async {}

  @override
  Future<bool> generateVideoThumb(String id) async => false;

  @override
  Future<FfiAddResult> addFiles({required String prefix, bool? wipe, bool? delete}) async =>
      FfiAddResult(
        added: BigInt.one,
        errors: const [],
        cancelled: false,
        wipe: null,
        pending: null,
        pendingGrow: null,
        deleted: null,
        problems: const [],
        needsGrowth: false,
      );

  @override
  Future<FfiAddResult> addFolder({required String prefix, bool? wipe, bool? delete}) =>
      addFiles(prefix: prefix, wipe: wipe, delete: delete);

  @override
  Future<FfiAddResult> importDropped({required String prefix, bool? wipe, bool? delete}) =>
      addFiles(prefix: prefix, wipe: wipe, delete: delete);

  @override
  Future<FfiAddResult> confirmImport({required String token, required bool wipe, bool? delete}) =>
      addFiles(prefix: '', wipe: wipe, delete: delete);

  @override
  Future<FfiAddResult> confirmContainerGrow(String token) =>
      addFiles(prefix: '');

  @override
  void discardImport(String token) {}

  @override
  Future<int> sharedWaiting() async => 0;

  @override
  Future<FfiAddResult> importShared({required String prefix, bool? delete}) =>
      addFiles(prefix: prefix, delete: delete);

  @override
  void discardShared() {}

  @override
  Future<String?> exportEntry(String id) async => '/tmp/exported';

  @override
  Future<FfiSaveResult?> saveToDevice(List<FfiItemRef> items) async => null;

  @override
  Future<FfiCheckResult> fmCheck(FfiOpRequest request) async => FfiCheckResult(
    count: BigInt.from(request.items.length),
    conflicts: const [],
    caseTwins: const [],
  );

  @override
  Future<FfiOpResult> fmApply(FfiOpRequest request, Map<String, String>? decisions) async {
    if (request.op == FfiOpKind.rename &&
        request.items.length == 1 &&
        request.newName != null) {
      final item = request.items.first;
      item.when(
        entry: (id) {
          final idx = entries.indexWhere((e) => e.id == id);
          if (idx >= 0) {
            final cur = entries[idx];
            final slash = cur.name.lastIndexOf('/');
            final prefix = slash >= 0 ? cur.name.substring(0, slash + 1) : '';
            entries[idx] = FfiEntryInfo(
              id: cur.id,
              name: '$prefix${request.newName}',
              size: cur.size,
              kind: cur.kind,
              tags: cur.tags,
            );
          }
        },
        folder: (path) {},
      );
    }
    return FfiOpResult(
      done: const [],
      skipped: const [],
      failed: const [],
      replaced: BigInt.zero,
      cancelled: false,
      undo: const [],
      mode: 'instant',
    );
  }

  @override
  Future<FfiOpResult> fmUndo(List<FfiUndoItem> items) async => FfiOpResult(
    done: const [],
    skipped: const [],
    failed: const [],
    replaced: BigInt.zero,
    cancelled: false,
    undo: null,
    mode: 'instant',
  );

  @override
  Future<String> fmMkdir(String path) async {
    if (!folders.contains(path)) folders.add(path);
    return path;
  }

  @override
  Future<FfiDeleteResult> fmDelete(List<FfiItemRef> items) async {
    var count = 0;
    for (final item in items) {
      item.when(
        entry: (id) {
          final before = entries.length;
          entries.removeWhere((e) => e.id == id);
          count += before - entries.length;
        },
        folder: (path) {
          folders.removeWhere((f) => f == path || f.startsWith('$path/'));
          final before = entries.length;
          entries.removeWhere((e) => e.name.startsWith('$path/'));
          count += before - entries.length;
        },
      );
    }
    return FfiDeleteResult(deleted: BigInt.from(count), errors: const []);
  }

  /// Deleted files, by the time they were deleted.
  final Map<int, List<FfiEntryInfo>> trash = {};
  int emptiedForImport = 0;

  @override
  Future<FfiTrashResult> fmTrash(List<FfiItemRef> items) async {
    final before = [...entries];
    final res = await fmDelete(items);
    final gone = before.where((e) => !entries.contains(e)).toList();
    trash[1767225600000 + trash.length] = gone;
    return FfiTrashResult(
      files: res.deleted,
      errors: const [],
      undo: [for (final e in gone) FfiUndoItem(id: e.id, name: e.name)],
    );
  }

  @override
  Future<List<FfiTrashItem>> trashList() async => [
    for (final MapEntry(key: time, value: files) in trash.entries)
      for (final e in files)
        FfiTrashItem(
          id: e.id,
          name: e.name,
          isFolder: false,
          size: e.size,
          deletedAt: time,
        ),
  ];

  @override
  Future<int> trashRestore(List<String> ids) async {
    var count = 0;
    for (final files in trash.values) {
      final back = files.where((e) => ids.contains(e.id)).toList();
      entries.addAll(back);
      files.removeWhere(back.contains);
      count += back.length;
    }
    return count;
  }

  @override
  Future<void> trashDelete(List<String> ids) async {
    for (final files in trash.values) {
      files.removeWhere((e) => ids.contains(e.id));
    }
  }

  @override
  Future<FfiAddResult> emptyTrashAndImport(String token) {
    emptiedForImport++;
    trash.clear();
    return addFiles(prefix: '');
  }

  @override
  Future<FfiExportResult?> fmExport(List<FfiItemRef> items) async => FfiExportResult(
    dest: '/tmp/export',
    files: BigInt.from(items.length),
    folders: BigInt.zero,
    bytes: BigInt.from(1024),
    skipped: const [],
    renamed: const [],
    cancelled: false,
  );

  @override
  Future<FfiTagChange> tagsAdd(List<FfiItemRef> items, String tag) async {
    var changed = 0;
    for (final item in items) {
      item.when(
        entry: (id) {
          final idx = entries.indexWhere((e) => e.id == id);
          if (idx >= 0 && !entries[idx].tags.contains(tag)) {
            final cur = entries[idx];
            entries[idx] = FfiEntryInfo(
              id: cur.id,
              name: cur.name,
              size: cur.size,
              kind: cur.kind,
              tags: [...cur.tags, tag],
            );
            changed++;
          }
        },
        folder: (_) {},
      );
    }
    return FfiTagChange(
      changed: BigInt.from(changed),
      files: BigInt.from(items.length),
      tag: tag,
    );
  }

  @override
  Future<FfiTagChange> tagsRemove(List<FfiItemRef> items, String tag) async =>
      FfiTagChange(changed: BigInt.one, files: BigInt.one, tag: tag);

  @override
  Future<FfiTagChange> tagsRename(String from, String to) async =>
      FfiTagChange(changed: BigInt.one, files: BigInt.one, tag: to);

  @override
  Future<FfiTagChange> tagsDelete(String tag) async =>
      FfiTagChange(changed: BigInt.one, files: BigInt.one, tag: tag);

  @override
  Future<FfiVaultSize> vaultSize() async => FfiVaultSize(
    bytes: BigInt.from(16 * 1024 * 1024),
    files: BigInt.from(entries.length),
    freeBytes: BigInt.from(10 * 1024 * 1024 * 1024),
  );

  @override
  Future<FfiVaultDetails> vaultDetails() async => FfiVaultDetails(
    folder: selectedPath ?? '/tmp/my-vault',
    algorithm: 'XChaCha20-Poly1305',
    kdfMemoryKib: 65536,
    kdfIterations: 3,
    kdfParallelism: 1,
    strength: 'Balanced',
    reservedBytes: fakeSync == null ? BigInt.from(16 * 1024 * 1024) : null,
    pageCount: fakeSync == null ? 256 : null,
    freePages: fakeSync == null ? 200 : null,
    pageSize: fakeSync == null ? 65536 : null,
    nextPageCount: fakeSync == null ? 512 : null,
    nextReservedBytes: fakeSync == null
        ? BigInt.from(32 * 1024 * 1024)
        : null,
    synced: fakeSync == null
        ? null
        : FfiSyncedDetails(
            hideUsed: true,
            large: false,
            totalBytes: BigInt.from(8 * 1024 * 1024),
            usedBytes: BigInt.from(3 * 1024 * 1024),
          ),
    hasRecoveryKey: hasRecoveryKey,
    requiresKeyfile: requiresKeyfile,
    memoryLocked: memoryLocked,
    protection: fakeSync == null ? protection : null,
  );

  FfiProtection protection = _protection(on: false);

  static FfiProtection _protection({required bool on}) => FfiProtection(
    isOn: on,
    bytes: BigInt.from(on ? 1024 * 1024 : 0),
    upToDate: on,
    lostPages: BigInt.zero,
  );

  @override
  Future<FfiRepaired> protectVault() async {
    protection = _protection(on: true);
    return FfiRepaired(pages: BigInt.zero, lost: BigInt.zero);
  }

  @override
  Future<void> unprotectVault() async => protection = _protection(on: false);

  @override
  Future<FfiCapacityStatus> growContainer({int? pageCount}) async {
    growCalls++;
    return FfiCapacityStatus(
      pageSize: 65536,
      pageCount: pageCount ?? 512,
      reservedBytes: BigInt.from(32 * 1024 * 1024),
      payloadPerPage: 65472,
      freePages: 456,
      nextPageCount: 1024,
      nextReservedBytes: BigInt.from(64 * 1024 * 1024),
    );
  }

  @override
  Future<FfiCompactionPlan?> containerCompactionPlan() async => null;

  @override
  Future<FfiCompactionPlan?> compactContainer() async => null;

  @override
  Future<FfiCheckView> checkContainer() async => FfiCheckView(
    headerOk: true,
    slots: [
      if (fakeSync == null) ...[
        FfiSlotView(authentic: true, generation: BigInt.from(4), reason: null),
        FfiSlotView(authentic: true, generation: BigInt.from(3), reason: null),
      ],
    ],
    syncStatus: fakeSync,
    health: 'clean',
    generation: BigInt.from(4),
    usedOlderGeneration: false,
    indexOk: true,
    indexReason: null,
    fullyOk: true,
    healthy: const [],
    damaged: const [],
    partial: const [],
    repairedPages: BigInt.zero,
  );

  /// What [saveOpenVersion] answers, and what it was asked.
  Future<String?> Function()? saveOpenVersionOverride;
  final List<bool> saveOpenVersionCalls = [];

  @override
  Future<String?> saveOpenVersion({required bool choosePlace}) async {
    saveOpenVersionCalls.add(choosePlace);
    final answer = saveOpenVersionOverride;
    return answer != null ? answer() : '/tmp/Test Vault (my version)';
  }

  // ---- Merging another copy ----

  List<FfiMergeCopy> fakeCopies = [];
  FfiMergeCopy? nextPickedCopy;

  /// What [openMerge] answers, or throws.
  FfiMergePreview Function(String path, String? password)? openMergeAnswer;

  /// What [runMerge] does; every call is recorded in [merges].
  void Function(FfiMergeDecision decision, bool grow)? onRunMerge;
  final List<(FfiMergeDecision, bool)> merges = [];
  int closeMergeCalls = 0;

  /// [runMerge] waits for it.
  Future<void>? mergeGate;

  @override
  Future<List<FfiMergeCopy>> mergeCopies() async => fakeCopies;

  @override
  Future<FfiMergeCopy?> pickMergeFolder() async => nextPickedCopy;

  @override
  Future<String?> pickMergeKeyfile() async => nextPickedKeyfileName;

  @override
  Future<FfiMergePreview> openMerge(String path, {String? password}) async =>
      openMergeAnswer!(path, password);

  @override
  Future<void> runMerge(FfiMergeDecision decision, {required bool grow}) async {
    merges.add((decision, grow));
    await mergeGate;
    onRunMerge?.call(decision, grow);
  }

  @override
  Future<void> closeMerge() async {
    closeMergeCalls++;
  }

  @override
  Future<String?> pickRecoverDest() async => '/tmp/recovered';

  @override
  Future<String?> recoverDestFromName(String name, {String? place}) async {
    lastRecoverPlace = place;
    return '/data/vaults/$name';
  }

  String? lastRecoverPlace;

  /// The folder in another app that the user picks for the next copy.
  String? remoteCopyFolder;

  @override
  Future<FfiCopyDest?> copyDestFromName(
    String name, {
    required String place,
    required bool toSynced,
  }) async => FfiCopyDest(
    path: (await recoverDestFromName(name, place: place))!,
    remoteFolder: remoteCopyFolder,
  );

  @override
  Future<FfiSalvageView> recoverContainer({
    required String dest,
    required String password,
    required bool includePartial,
  }) async {
    // Like the backend: progress updates while copying.
    events.add(
      PyxisEvent.progress(
        label: 'Recovering… 3/3',
        done: BigInt.from(3),
        total: BigInt.from(3),
        cancellable: true,
        bytes: false,
      ),
    );
    await Future<void>.delayed(Duration.zero);
    return _salvage(dest);
  }

  FfiSalvageView _salvage(String dest) => FfiSalvageView(
    dest: dest,
    usedOlderGeneration: false,
    generation: BigInt.from(4),
    recovered: const [],
    partialRecovered: const [],
    lost: const [],
    partialSkipped: const [],
    droppedKeyfile: false,
  );

  @override
  Future<FfiSalvageView> recoverContainerIntoDir({
    required String source,
    required String dest,
    required String sourcePassword,
    required String destPassword,
    required bool includePartial,
  }) async {
    recoverIntoDirCalls++;
    lastRecoverSource = source;
    lastRecoverDest = dest;
    lastRecoverIncludePartial = includePartial;
    if (recoverIntoDirError != null) {
      final err = recoverIntoDirError!;
      recoverIntoDirError = null;
      throw err;
    }
    if (nextError != null) {
      final err = nextError!;
      nextError = null;
      throw err;
    }
    if (destPassword.runes.length < 8) {
      throw const FfiError(
        code: 'invalid-input',
        message: 'Use at least 8 characters for the vault password.',
        hint: '',
        detail: '',
      );
    }
    if (sourcePassword != password) {
      throw const FfiError(
        code: 'wrong-password',
        message: 'Wrong password.',
        hint: 'Check Caps Lock and try again.',
        detail: '',
      );
    }
    final custom = onRecoverContainerIntoDir;
    final view = custom != null
        ? await custom(
            source: source,
            dest: dest,
            includePartial: includePartial,
          )
        : FfiSalvageView(
            dest: dest,
            usedOlderGeneration: readOnly,
            generation: BigInt.from(4),
            recovered: [
              for (final e in entries)
                FfiHealthyView(
                  name: e.name,
                  kind: 'file',
                  size: e.size,
                  thumbnailOk: true,
                ),
            ],
            partialRecovered: const [],
            lost: const [],
            partialSkipped: const [],
            droppedKeyfile: false,
          );
    password = destPassword;
    readOnly = false;
    vaultWarning = null;
    requiresKeyfile = false;
    activeKeyfile = null;
    hasRecoveryKey = false;
    activeRecoveryKey = null;
    return view;
  }

  @override
  Future<void> changePassword({
    required String currentPassword,
    required String newPassword,
    String? strength,
  }) async {
    password = newPassword;
  }

  @override
  Future<FfiRekeyResult> rekeyVault(String password) async {
    hasRecoveryKey = false;
    activeRecoveryKey = null;
    return FfiRekeyResult(
      reencrypted: BigInt.from(entries.length),
      cancelled: false,
      locked: false,
    );
  }

  @override
  Future<FfiQuickStatus> quickStatus() async =>
      fakeQuickStatus ??
      const FfiQuickStatus(
        enabled: false,
        allowed: false,
        autoPrompt: false,
        reason: null,
        message: 'Quick unlock is off.',
        policy: null,
        preset: null,
        keyLevel: null,
        turnedOff: null,
      );

  @override
  Future<void> quickUnlock() async {
    unlocked = true;
  }

  @override
  Future<void> quickEnable({
    required String password,
    String? preset,
    FfiQuickPolicy? policy,
    required bool autoPrompt,
  }) async {}

  @override
  Future<FfiQuickPolicyChange> quickSetPolicy({
    String? preset,
    FfiQuickPolicy? policy,
    required bool autoPrompt,
    String? password,
  }) async => const FfiQuickPolicyChange(needsPassword: false);

  @override
  Future<void> quickDisable() async {}

  @override
  Future<void> quickLockRequirePassword() async {
    quickLockCalls++;
    unlocked = false;
  }

  @override
  Future<void> onAppPaused() async {}

  @override
  Future<int> onAppResumed() async => 0;

  @override
  void onWindowHidden() {}

  @override
  void onDragDrop(String kind, List<String> paths) {}

  @override
  void recordWatchdogProbe(int delayMs) {}

  @override
  Future<FfiMainThreadLag> diagPing() async => FfiMainThreadLag(
    worstMs: BigInt.from(12),
    waitingMs: BigInt.zero,
    events: const ['app resumed'],
  );

  FfiArchiveInspection? fakeArchiveInspection;
  String? fakeArchivePassword;
  FfiCreateArchiveRequest? lastCreateArchiveRequest;
  FfiExtractRequest? lastExtractRequest;

  String? fakePdfPassword;
  int fakePdfPageCount = 2;
  List<FfiPdfSearchHit> fakePdfSearchHits = const [];
  final List<String?> closedPdfTokens = [];

  /// Opening a PDF takes until this completes.
  Completer<void>? fakePdfOpening;

  /// What rendering a page of a PDF fails with.
  FfiError? fakePdfRenderError;
  int pdfRenderCount = 0;

  @override
  Future<FfiArchiveInspection> inspectArchive(
    String entryId, {
    String? password,
  }) async {
    if (fakeArchivePassword != null &&
        password != null &&
        password.isNotEmpty &&
        password != fakeArchivePassword) {
      throw const FfiError(
        code: 'other',
        message: 'Wrong archive password.',
        hint: '',
        detail: '',
      );
    }
    if (fakeArchiveInspection != null) {
      if (fakeArchiveInspection!.headerEncrypted &&
          password != null &&
          password == fakeArchivePassword) {
        return FfiArchiveInspection(
          format: fakeArchiveInspection!.format,
          encrypted: true,
          headerEncrypted: false,
          entryCount: BigInt.from(2),
          totalUncompressedBytes: BigInt.from(2048),
          sampleNames: const ['doc.txt', 'photo.jpg'],
          truncatedSample: false,
        );
      }
      return fakeArchiveInspection!;
    }
    return FfiArchiveInspection(
      format: FfiArchiveFormat.zip,
      encrypted: false,
      headerEncrypted: false,
      entryCount: BigInt.from(2),
      totalUncompressedBytes: BigInt.from(1024),
      sampleNames: const ['a.txt', 'b.txt'],
      truncatedSample: false,
    );
  }

  @override
  Future<FfiExtractResult> extractArchive(FfiExtractRequest request) async {
    lastExtractRequest = request;
    if (fakeArchivePassword != null &&
        request.password != fakeArchivePassword) {
      throw const FfiError(
        code: 'other',
        message: 'Wrong archive password.',
        hint: '',
        detail: '',
      );
    }
    return FfiExtractResult(
      format: fakeArchiveInspection?.format ?? FfiArchiveFormat.zip,
      destFolder: request.createSubfolder
          ? (request.destFolder.isEmpty
              ? 'extracted'
              : '${request.destFolder}/extracted')
          : request.destFolder,
      extractedFiles: BigInt.from(2),
      createdFolders: BigInt.one,
      skipped: const [],
      failed: const [],
      cancelled: false,
      archiveDeleted: request.deleteArchive,
    );
  }

  @override
  Future<FfiCreateArchiveResult> createArchive(
    FfiCreateArchiveRequest request,
  ) async {
    lastCreateArchiveRequest = request;
    final ext = switch (request.format) {
      FfiArchiveFormat.zip => 'zip',
      FfiArchiveFormat.sevenZ => '7z',
      FfiArchiveFormat.rar => 'rar',
    };
    final name = request.archiveName.endsWith('.$ext')
        ? request.archiveName
        : '${request.archiveName}.$ext';
    return FfiCreateArchiveResult(
      entryId: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      name: name,
      format: request.format,
      size: BigInt.from(4096),
      filesArchived: BigInt.from(request.items.length),
      foldersArchived: BigInt.zero,
      originalsDeleted: request.deleteOriginals
          ? BigInt.from(request.items.length)
          : BigInt.zero,
      cancelled: false,
    );
  }

  // ---- Disc images -------------------------------------------------------

  static const fakeDiscToken = 'fake-disc-token';
  final List<String?> closedDiscTokens = [];
  FfiDiscExtractRequest? lastDiscExtractRequest;
  final List<int> discFoldersListed = [];
  bool discOpen = false;

  /// Set to make the fake disc a DVD.
  FfiDiscDvd? discDvd;
  Uint8List? lastDiscImageBytes;

  static FfiDiscMember _discMember(
    int index,
    String name,
    String kind, {
    int size = 0,
    int childCount = 0,
    String? problem,
  }) => FfiDiscMember(
    index: index,
    name: name,
    kind: kind,
    isDir: kind == 'folder',
    size: BigInt.from(size),
    modified: null,
    hidden: false,
    childCount: childCount,
    problem: problem,
  );

  /// root(0): docs/(1) [readme.md(3)], photo.jpg(2), manual.pdf(4),
  /// movie.mp4(5), bad name(6, refused), backup.zip(7).
  final Map<int, FfiDiscFolder> fakeDiscFolders = {
    0: FfiDiscFolder(
      index: 0,
      parent: null,
      path: '',
      children: [
        _discMember(1, 'docs', 'folder', childCount: 1),
        _discMember(4, 'manual.pdf', 'pdf', size: 4096),
        _discMember(5, 'movie.mp4', 'video', size: 1 << 20),
        _discMember(7, 'backup.zip', 'archive', size: 100),
        _discMember(2, 'photo.jpg', 'image', size: 2048),
        _discMember(6, 'CON', 'file', size: 10, problem: 'Unsafe name.'),
      ],
    ),
    1: FfiDiscFolder(
      index: 1,
      parent: 0,
      path: 'docs',
      children: [_discMember(3, 'readme.md', 'text', size: 12)],
    ),
  };

  @override
  Future<FfiDiscInfo> inspectDisc(String entryId) async {
    final err = nextError;
    if (err != null) {
      nextError = null;
      throw err;
    }
    discOpen = true;
    return FfiDiscInfo(
      token: fakeDiscToken,
      entryId: entryId,
      volumeLabel: 'HOLIDAY_2026',
      systemId: '',
      publisher: '',
      preparer: '',
      application: '',
      created: null,
      modified: null,
      names: 'joliet',
      joliet: true,
      rockRidge: false,
      udf: false,
      boot: const [],
      fileCount: 5,
      folderCount: 1,
      totalBytes: BigInt.from(4096 + 2048 + 12 + 10 + (1 << 20)),
      imageBytes: BigInt.from(2 << 20),
      skipped: const FfiDiscSkipped(
        symlinks: 1,
        special: 0,
        malformed: 0,
        loops: 0,
        tooDeep: 0,
        outOfRange: 0,
        unsupported: 0,
      ),
      dvd: discDvd,
      root: fakeDiscFolders[0]!,
    );
  }

  void _checkDiscToken(String token) {
    if (token != fakeDiscToken || !discOpen) {
      throw const FfiError(
        code: 'other',
        message: 'That disc image is no longer open.',
        hint: '',
        detail: '',
      );
    }
  }

  @override
  Future<FfiDiscFolder> listDiscFolder({
    required String token,
    required int index,
  }) async {
    _checkDiscToken(token);
    discFoldersListed.add(index);
    return fakeDiscFolders[index]!;
  }

  @override
  Future<MediaBytes> getDiscImage({
    required String token,
    required int index,
  }) async {
    _checkDiscToken(token);
    final media = MediaBytes(
      bytes: Uint8List.fromList(const [
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, //
        0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE,
        0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63,
        0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD,
        0x8D, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
        0x42, 0x60, 0x82,
      ]),
      mime: 'image/png',
    );
    lastDiscImageBytes = media.bytes;
    return media;
  }

  @override
  Future<String> readDiscText({
    required String token,
    required int index,
  }) async {
    _checkDiscToken(token);
    return '# Hello disc';
  }

  @override
  Future<FfiPdfOpenResult> openDiscPdf({
    required String token,
    required int index,
    String? password,
  }) async {
    _checkDiscToken(token);
    return openPdf(entryId: 'disc-$index', password: password);
  }

  @override
  Future<FfiDiscExtractResult> extractDisc(
    FfiDiscExtractRequest request,
  ) async {
    _checkDiscToken(request.token);
    lastDiscExtractRequest = request;
    return FfiDiscExtractResult(
      destFolder: request.createSubfolder
          ? (request.destFolder.isEmpty
                ? 'holiday'
                : '${request.destFolder}/holiday')
          : request.destFolder,
      extractedFiles: BigInt.from(
        request.items.isEmpty ? 4 : request.items.length,
      ),
      createdFolders: BigInt.one,
      skipped: const [FfiArchiveIssue(name: 'CON', reason: 'Unsafe name.')],
      failed: const [],
      cancelled: false,
      discSkipped: const FfiDiscSkipped(
        symlinks: 1,
        special: 0,
        malformed: 0,
        loops: 0,
        tooDeep: 0,
        outOfRange: 0,
        unsupported: 0,
      ),
    );
  }

  @override
  Future<void> closeDisc({String? token}) async {
    closedDiscTokens.add(token);
    if (token == null || token == fakeDiscToken) discOpen = false;
  }

  @override
  Future<FfiPdfOpenResult> openPdf({
    required String entryId,
    String? password,
  }) async {
    await fakePdfOpening?.future;
    if (fakePdfPassword != null) {
      if (password == null || password.isEmpty) {
        return const FfiPdfOpenResult(
          docToken: null,
          pageCount: 0,
          pages: [],
          encrypted: true,
          passwordRequired: true,
        );
      }
      if (password != fakePdfPassword) {
        throw const FfiError(
          code: 'other',
          message: 'Wrong PDF password.',
          hint: '',
          detail: '',
        );
      }
    }
    return FfiPdfOpenResult(
      docToken: 'fake-pdf-tok-$entryId',
      pageCount: fakePdfPageCount,
      pages: List.generate(
        fakePdfPageCount,
        (_) => const FfiPdfPageSize(widthPt: 612, heightPt: 792),
      ),
      encrypted: fakePdfPassword != null,
      passwordRequired: false,
    );
  }

  @override
  Future<MediaBytes> renderPdfPage({
    required String docToken,
    required int pageIndex,
    required int targetWidthPx,
  }) async {
    pdfRenderCount++;
    final error = fakePdfRenderError;
    if (error != null) throw error;
    final png = Uint8List.fromList(const [
      0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
      0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
      0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00,
      0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
      0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
      0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ]);
    return MediaBytes(bytes: png, mime: 'image/png');
  }

  @override
  Future<List<FfiPdfSearchHit>> searchPdf({
    required String docToken,
    required String query,
  }) async {
    return fakePdfSearchHits;
  }

  @override
  Future<void> closePdf({String? docToken}) async {
    closedPdfTokens.add(docToken);
  }

  final Map<String, String> fakeTextFiles = {};
  int _nextTextId = 1;

  @override
  Future<String> readTextFile({required String entryId}) async {
    if (!unlocked) {
      throw const FfiError(
        code: 'vault-locked',
        message: 'The vault is locked.',
        hint: '',
        detail: '',
      );
    }
    return fakeTextFiles[entryId] ?? '';
  }

  /// Saving a note never ends (a stick that does not answer).
  bool textWritesHang = false;

  @override
  Future<FfiEntryInfo> saveTextFile({
    required String entryId,
    required String content,
  }) async {
    if (textWritesHang) await Completer<void>().future;
    if (!unlocked) {
      throw const FfiError(
        code: 'vault-locked',
        message: 'The vault is locked.',
        hint: '',
        detail: '',
      );
    }
    final idx = entries.indexWhere((e) => e.id == entryId);
    if (idx < 0) {
      throw const FfiError(
        code: 'not-found',
        message: 'Entry not found.',
        hint: '',
        detail: '',
      );
    }
    fakeTextFiles[entryId] = content;
    final prev = entries[idx];
    final updated = FfiEntryInfo(
      id: prev.id,
      name: prev.name,
      size: BigInt.from(content.length),
      kind: prev.kind,
      tags: prev.tags,
    );
    entries[idx] = updated;
    return updated;
  }

  @override
  Future<FfiEntryInfo> createTextFile({
    required String folder,
    required String fileName,
    required String content,
  }) async {
    if (textWritesHang) await Completer<void>().future;
    if (!unlocked) {
      throw const FfiError(
        code: 'vault-locked',
        message: 'The vault is locked.',
        hint: '',
        detail: '',
      );
    }
    final cleanFolder = folder.trim();
    final fullName = cleanFolder.isEmpty ? fileName : '$cleanFolder/$fileName';
    if (entries.any((e) => e.name == fullName)) {
      throw const FfiError(
        code: 'already-exists',
        message: 'A file with that name already exists.',
        hint: '',
        detail: '',
      );
    }
    final id = 'text_${(_nextTextId++).toString().padLeft(27, '0')}';
    final created = FfiEntryInfo(
      id: id,
      name: fullName,
      size: BigInt.from(content.length),
      kind: 'text',
      tags: const [],
    );
    entries.add(created);
    fakeTextFiles[id] = content;
    return created;
  }

  /// Optional override for duplicate scan results in widget tests.
  DuplicateScanResult? fakeDuplicatesResult;

  /// Entry IDs that report having EXIF metadata when stripped in tests.
  final Set<String> fakeExifEntries = {};

  /// Entry IDs stripped via [stripImageMetadata].
  final List<String> strippedEntryIds = [];

  @override
  Future<List<TextSearchHit>> searchTextFiles({required String query}) async {
    if (!unlocked) {
      throw const FfiError(
        code: 'vault-locked',
        message: 'The vault is locked.',
        hint: '',
        detail: '',
      );
    }
    final q = query.trim().toLowerCase();
    if (q.isEmpty) return const [];
    final hits = <TextSearchHit>[];
    for (final e in entries) {
      if (e.kind != 'text') continue;
      final content = fakeTextFiles[e.id] ?? '';
      final lines = content.split('\n');
      int? firstLine;
      String? snippet;
      var count = 0;
      for (var i = 0; i < lines.length; i++) {
        if (lines[i].toLowerCase().contains(q)) {
          count++;
          firstLine ??= i + 1;
          snippet ??= lines[i].trim();
        }
      }
      if (firstLine != null) {
        hits.add(
          TextSearchHit(
            entryId: e.id,
            name: e.name,
            lineNumber: firstLine,
            matchCount: count,
            snippet: snippet ?? '',
          ),
        );
      }
    }
    return hits;
  }

  @override
  Future<StripMetadataResult> stripImageMetadata({
    required String entryId,
  }) async {
    if (!unlocked) {
      throw const FfiError(
        code: 'vault-locked',
        message: 'The vault is locked.',
        hint: '',
        detail: '',
      );
    }
    final idx = entries.indexWhere((e) => e.id == entryId);
    if (idx < 0) {
      throw const FfiError(
        code: 'not-found',
        message: 'Entry not found.',
        hint: '',
        detail: '',
      );
    }
    strippedEntryIds.add(entryId);
    final entry = entries[idx];
    final oldSize = entry.size.toInt();
    final hadMeta = fakeExifEntries.remove(entryId);
    final newSize = hadMeta ? (oldSize - 1024).clamp(1, oldSize) : oldSize;
    if (hadMeta) {
      entries[idx] = FfiEntryInfo(
        id: entry.id,
        name: entry.name,
        size: BigInt.from(newSize),
        kind: entry.kind,
        tags: entry.tags,
      );
    }
    return StripMetadataResult(
      entryId: entryId,
      hadMetadata: hadMeta,
      oldSize: oldSize,
      newSize: newSize,
    );
  }

  /// What [findDates] finds, by the id of the file: seconds since 1970.
  Map<String, int> datesInFiles = {};

  @override
  Future<FfiFoundDates> findDates() async {
    var lookedAt = 0, found = 0;
    for (final (i, e) in entries.indexed) {
      if (e.taken != null || !(e.kind == 'image' || e.kind == 'video')) {
        continue;
      }
      lookedAt++;
      final taken = datesInFiles[e.id];
      if (taken == null) continue;
      found++;
      entries[i] = FfiEntryInfo(
        id: e.id,
        name: e.name,
        size: e.size,
        kind: e.kind,
        tags: e.tags,
        taken: taken,
      );
    }
    return FfiFoundDates(lookedAt: lookedAt, found: found);
  }

  /// How often the whole vault was searched for duplicates.
  int duplicateScans = 0;

  /// [findDuplicates] is not done before this is, and fails with it.
  Future<void>? duplicatesAnswer;

  @override
  Future<DuplicateScanResult> findDuplicates() async {
    duplicateScans++;
    await duplicatesAnswer;
    if (!unlocked) {
      throw const FfiError(
        code: 'vault-locked',
        message: 'The vault is locked.',
        hint: '',
        detail: '',
      );
    }
    if (fakeDuplicatesResult != null) {
      // Filter out any entries that were deleted since setting the stub.
      final liveIds = entries.map((e) => e.id).toSet();
      final groups = <DuplicateGroup>[];
      var dupFiles = 0;
      var reclaim = 0;
      for (final g in fakeDuplicatesResult!.groups) {
        final kept = g.entries.where((e) => liveIds.contains(e.id)).toList();
        if (kept.length >= 2) {
          groups.add(DuplicateGroup(size: g.size, entries: kept));
          dupFiles += kept.length - 1;
          reclaim += g.size * (kept.length - 1);
        }
      }
      return DuplicateScanResult(
        groups: groups,
        duplicateFiles: dupFiles,
        reclaimableBytes: reclaim,
      );
    }
    return const DuplicateScanResult(
      groups: [],
      duplicateFiles: 0,
      reclaimableBytes: 0,
    );
  }

  @override
  Future<String?> pickKeyfile() async {
    pendingKeyfile = nextPickedKeyfileName;
    return pendingKeyfile;
  }

  @override
  Future<String> useKeyfile(String path) async =>
      pendingKeyfile = path.split('/').last;

  @override
  Future<String?> generateKeyfile() async {
    pendingKeyfile = nextGeneratedKeyfileName;
    return pendingKeyfile;
  }

  @override
  Future<void> clearPendingKeyfile() async {
    pendingKeyfile = null;
  }

  @override
  Future<String> generateRecoveryKey({required String currentPassword}) async {
    if (!unlocked) {
      throw const FfiError(
        code: 'vault-locked',
        message: 'The vault is locked.',
        hint: '',
        detail: '',
      );
    }
    if (currentPassword != password) {
      throw const FfiError(
        code: 'wrong-password',
        message: 'Wrong password.',
        hint: '',
        detail: '',
      );
    }
    recoveryGenerateCount++;
    final n = recoveryGenerateCount.toString().padLeft(4, '0');
    activeRecoveryKey =
        'PYXIS-$n-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-JJJJ-KKKK-MMMM-NNNN-PPPP';
    hasRecoveryKey = true;
    return activeRecoveryKey!;
  }

  @override
  Future<void> removeRecoveryKey({required String currentPassword}) async {
    if (!unlocked) {
      throw const FfiError(
        code: 'vault-locked',
        message: 'The vault is locked.',
        hint: '',
        detail: '',
      );
    }
    if (currentPassword != password) {
      throw const FfiError(
        code: 'wrong-password',
        message: 'Wrong password.',
        hint: '',
        detail: '',
      );
    }
    if (!hasRecoveryKey) {
      throw const FfiError(
        code: 'no-recovery-key',
        message: 'This vault does not have a recovery key.',
        hint: '',
        detail: '',
      );
    }
    hasRecoveryKey = false;
    activeRecoveryKey = null;
  }

  @override
  Future<void> unlockWithRecoveryKey({
    required String recoveryKey,
    required String newPassword,
    required bool keepRecovery,
    required bool usePendingKeyfile,
  }) async {
    if (!hasRecoveryKey || activeRecoveryKey == null) {
      throw const FfiError(
        code: 'no-recovery-key',
        message: 'This vault does not have a recovery key enabled.',
        hint: '',
        detail: '',
      );
    }
    if (recoveryKey.trim().toUpperCase() != activeRecoveryKey!.toUpperCase()) {
      throw const FfiError(
        code: 'invalid-recovery-key',
        message: 'That recovery key is invalid or does not match this vault.',
        hint: '',
        detail: '',
      );
    }
    password = newPassword;
    if (!keepRecovery) {
      hasRecoveryKey = false;
      activeRecoveryKey = null;
    }
    if (usePendingKeyfile) {
      if (pendingKeyfile == null) {
        throw const FfiError(
          code: 'keyfile-required',
          message: 'Choose a keyfile first.',
          hint: '',
          detail: '',
        );
      }
      requiresKeyfile = true;
      activeKeyfile = pendingKeyfile;
      pendingKeyfile = null;
    } else {
      requiresKeyfile = false;
      activeKeyfile = null;
    }
    unlocked = true;
  }

  @override
  Future<void> setKeyfile({
    required String currentPassword,
    required bool attachPending,
  }) async {
    if (!unlocked) {
      throw const FfiError(
        code: 'vault-locked',
        message: 'The vault is locked.',
        hint: '',
        detail: '',
      );
    }
    if (currentPassword != password) {
      throw const FfiError(
        code: 'wrong-password',
        message: 'Wrong password.',
        hint: '',
        detail: '',
      );
    }
    if (attachPending) {
      if (pendingKeyfile == null) {
        throw const FfiError(
          code: 'keyfile-required',
          message: 'Choose or generate a keyfile first.',
          hint: '',
          detail: '',
        );
      }
      requiresKeyfile = true;
      activeKeyfile = pendingKeyfile;
      pendingKeyfile = null;
    } else {
      requiresKeyfile = false;
      activeKeyfile = null;
    }
  }

  @override
  Future<void> shutdown() async {
    await events.close();
  }
}
