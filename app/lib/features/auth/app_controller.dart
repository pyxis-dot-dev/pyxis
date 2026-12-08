import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/backend.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/secure_clipboard.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/media/audio_controller.dart';
import 'package:pyxis/media/media_cache.dart';
import 'package:pyxis/media/media_session.dart';
import 'package:pyxis/features/auth/idle_controller.dart';

enum AppScreen { start, unlock, create, vault }

class ProgressState {
  const ProgressState({
    required this.label,
    required this.done,
    required this.total,
    required this.cancellable,
  });

  final String label;
  final int done;
  final int total;
  final bool cancellable;

  double? get fraction => total > 0 ? (done / total).clamp(0.0, 1.0) : null;
}

/// Top-level application state coordinator shared across all 4 UI slices.
class PyxisAppController extends ChangeNotifier {
  PyxisAppController(
    this.backend, {
    MediaMemoryCache? cache,
    SecureClipboardController? secureClipboard,
  }) : mediaCache = cache ?? MediaMemoryCache(),
       secureClipboard = secureClipboard ?? SecureClipboardController() {
    appInfo = backend.appInfo();
    platformInfo = backend.platformInfo();
    settings = backend.getSettings();
    strengthChoices = backend.kdfPresets();

    autoLock = AutoLockController(onAutoLock: () => lockVault(reason: 'Auto-locked after inactivity.'));
    autoLock.configure(
      autoLockMinutes: settings.autoLockMinutes,
      playbackKeepsUnlocked: settings.playbackKeepsUnlocked,
    );

    final handle = backend.rawHandle;
    audio = PyxisAudioController(
      handle: handle,
      onPlaybackActivity: () => autoLock.recordActivity(),
    );
    if (handle != null) {
      mediaSession = MediaSession(
        handle: handle,
        cache: mediaCache,
        onVideoThumbReady: (entryId) {
          _thumbVersions[entryId] = (_thumbVersions[entryId] ?? 0) + 1;
          notifyListeners();
        },
        onPlaybackActivity: () => autoLock.recordActivity(),
      );
    }

    _eventSub = backend.subscribeEvents().listen(_onEvent);
    if (platformInfo.platform == 'android') {
      unawaited(refreshMobileVaults());
    }
  }

  final PyxisBackend backend;
  final MediaMemoryCache mediaCache;
  final SecureClipboardController secureClipboard;
  MediaSession? mediaSession;
  late final PyxisAudioController audio;
  late final AutoLockController autoLock;

  late final FfiAppInfo appInfo;
  late final FfiPlatformInfo platformInfo;
  late FfiSettingsView settings;
  late final FfiStrengthChoices strengthChoices;

  AppScreen screen = AppScreen.start;
  FfiFolderInfo? pendingFolder;
  String? pendingKeyfileName;
  List<FfiVaultEntry> mobileVaults = const [];
  FfiVaultInfo? vaultInfo;
  FfiEntryList? entryList;
  FfiQuickStatus? quickStatus;
  Map<String, int>? kdfEstimatesMs;

  PyxisUiError? error;
  String? statusBanner;
  ProgressState? progress;
  int sharedWaitingCount = 0;
  bool busy = false;
  bool dropOverlayVisible = false;
  bool dropAccepted = false;
  PyxisSurfaceTheme surfaceTheme = PyxisSurfaceTheme.midnight;
  PyxisAccentPreset accentPreset = PyxisAccentPreset.blue;

  void setSurfaceTheme(PyxisSurfaceTheme next) {
    if (surfaceTheme == next) return;
    surfaceTheme = next;
    notifyListeners();
  }

  void toggleAmoledTheme() {
    setSurfaceTheme(
      surfaceTheme == PyxisSurfaceTheme.amoled
          ? PyxisSurfaceTheme.midnight
          : PyxisSurfaceTheme.amoled,
    );
  }

  void setAccentPreset(PyxisAccentPreset next) {
    if (accentPreset == next) return;
    accentPreset = next;
    notifyListeners();
  }

  final Map<String, int> _thumbVersions = {};
  StreamSubscription<PyxisEvent>? _eventSub;

  int thumbVersion(String entryId) => _thumbVersions[entryId] ?? 0;

  void notifyThumbUpdated(String entryId) {
    mediaCache.evict(entryId, thumb: true, full: false);
    _thumbVersions[entryId] = (_thumbVersions[entryId] ?? 0) + 1;
    notifyListeners();
  }

  /// Evicts both thumbnail and full-resolution RAM/ImageCache copies for
  /// [entryId] (e.g. after in-place EXIF metadata stripping).
  void notifyMediaReplaced(String entryId) {
    mediaCache.evict(entryId, thumb: true, full: true);
    _thumbVersions[entryId] = (_thumbVersions[entryId] ?? 0) + 1;
    notifyListeners();
  }

  void clearError() {
    if (error != null) {
      error = null;
      notifyListeners();
    }
  }

  void setError(Object raw) {
    error = PyxisUiError.from(raw);
    notifyListeners();
  }

  void discardSharedFiles() {
    backend.discardShared();
    sharedWaitingCount = 0;
    notifyListeners();
  }

  void setStatusBanner(String? message) {
    statusBanner = message;
    notifyListeners();
  }

  void _setBusy(bool value) {
    busy = value;
    autoLock.setBusy(value);
    notifyListeners();
  }

  void _onEvent(PyxisEvent event) {
    event.when(
      progress: (label, done, total, cancellable) {
        progress = ProgressState(
          label: label,
          done: done.toInt(),
          total: total.toInt(),
          cancellable: cancellable,
        );
        notifyListeners();
      },
      windowHidden: () {
        if (screen == AppScreen.vault && settings.lockWhenHidden) {
          unawaited(lockVault(reason: 'Locked when window was hidden.'));
        }
      },
      lockedInBackground: () {
        unawaited(_handleLockedLocally(reason: 'Locked in background.'));
      },
      fileDrop: (phase, count, accepted) {
        if (phase == 'enter') {
          dropOverlayVisible = true;
          dropAccepted = accepted;
          notifyListeners();
        } else if (phase == 'leave') {
          dropOverlayVisible = false;
          notifyListeners();
        } else if (phase == 'drop') {
          dropOverlayVisible = false;
          notifyListeners();
        }
      },
      sharedWaiting: (count) {
        sharedWaitingCount = count.toInt();
        notifyListeners();
      },
    );
  }

  // ---- Start screen & vault selection ------------------------------------

  Future<void> refreshMobileVaults() async {
    try {
      mobileVaults = await backend.mobileVaults();
      notifyListeners();
    } catch (e) {
      error = PyxisUiError.from(e);
      notifyListeners();
    }
  }

  Future<void> pickExistingVault() async {
    clearError();
    try {
      final picked = await backend.pickVault();
      if (picked != null) {
        await _openFolderInfo(picked);
      }
    } catch (e) {
      error = PyxisUiError.from(e);
      notifyListeners();
    }
  }

  Future<void> pickFolderForNewOrExisting() async {
    clearError();
    try {
      final picked = await backend.pickFolder();
      if (picked != null) {
        await _openFolderInfo(picked);
      }
    } catch (e) {
      error = PyxisUiError.from(e);
      notifyListeners();
    }
  }

  Future<void> openLastVault() async {
    clearError();
    try {
      final info = await backend.openLastVault();
      await _openFolderInfo(info);
    } catch (e) {
      error = PyxisUiError.from(e);
      notifyListeners();
    }
  }

  Future<void> openKnownVault(String path) async {
    clearError();
    try {
      final info = await backend.openKnownVault(path);
      await _openFolderInfo(info);
    } catch (e) {
      error = PyxisUiError.from(e);
      notifyListeners();
    }
  }

  Future<void> mobileChooseVault({
    required String name,
    required bool create,
    String? place,
  }) async {
    clearError();
    try {
      final info = await backend.mobileChooseVault(
        name: name,
        create: create,
        place: place,
      );
      await _openFolderInfo(info);
    } catch (e) {
      error = PyxisUiError.from(e);
      notifyListeners();
    }
  }

  Future<void> moveMobileVault(String vault) async {
    clearError();
    _setBusy(true);
    try {
      final moved = await backend.moveVault(vault);
      if (moved != null) {
        statusBanner = moved.oldLeft
            ? 'Vault moved to ${moved.place}. Old copy could not be removed automatically.'
            : 'Vault moved to ${moved.place}.';
        await refreshMobileVaults();
      }
    } catch (e) {
      error = PyxisUiError.from(e);
    } finally {
      progress = null;
      _setBusy(false);
    }
  }

  Future<void> forgetLastVault() async {
    clearError();
    try {
      settings = await backend.forgetLastVault();
      notifyListeners();
    } catch (e) {
      error = PyxisUiError.from(e);
      notifyListeners();
    }
  }

  Future<void> _openFolderInfo(FfiFolderInfo info) async {
    pendingFolder = info;
    pendingKeyfileName = null;
    quickStatus = null;
    unawaited(backend.clearPendingKeyfile().catchError((_) {}));
    if (info.kind == 'vault') {
      screen = AppScreen.unlock;
      notifyListeners();
      if (platformInfo.quickUnlock) {
        await refreshQuickStatus();
      }
    } else if (info.kind == 'empty') {
      screen = AppScreen.create;
      notifyListeners();
      unawaited(runKdfBenchmark());
    } else {
      error = PyxisUiError(
        code: 'not-a-vault',
        message: 'This folder already has other files in it and is not a Pyxis vault.',
        hint: 'Pick an empty folder to create a new vault, or choose a folder containing vault.pxh.',
      );
      notifyListeners();
    }
  }

  void backToStart() {
    clearError();
    pendingFolder = null;
    pendingKeyfileName = null;
    quickStatus = null;
    unawaited(backend.clearPendingKeyfile().catchError((_) {}));
    screen = AppScreen.start;
    notifyListeners();
  }

  // ---- Keyfile 2FA & Recovery Key (Phase 3) ------------------------------

  Future<String?> pickKeyfile() async {
    clearError();
    try {
      final name = await backend.pickKeyfile();
      if (name != null) {
        pendingKeyfileName = name;
        notifyListeners();
      }
      return name;
    } catch (e) {
      error = PyxisUiError.from(e);
      notifyListeners();
      return null;
    }
  }

  Future<String?> generateKeyfile() async {
    clearError();
    try {
      final name = await backend.generateKeyfile();
      if (name != null) {
        pendingKeyfileName = name;
        notifyListeners();
      }
      return name;
    } catch (e) {
      error = PyxisUiError.from(e);
      notifyListeners();
      return null;
    }
  }

  Future<void> clearPendingKeyfile() async {
    try {
      await backend.clearPendingKeyfile();
    } catch (_) {}
    if (pendingKeyfileName != null) {
      pendingKeyfileName = null;
      notifyListeners();
    }
  }

  Future<bool> unlockWithRecoveryKey({
    required String recoveryKey,
    required String newPassword,
    required bool keepRecovery,
    required bool usePendingKeyfile,
  }) async {
    clearError();
    _setBusy(true);
    try {
      await backend.unlockWithRecoveryKey(
        recoveryKey: recoveryKey,
        newPassword: newPassword,
        keepRecovery: keepRecovery,
        usePendingKeyfile: usePendingKeyfile,
      );
      await _enterUnlockedVault();
      statusBanner = keepRecovery
          ? 'Unlocked with recovery key. Your new password is active.'
          : 'Unlocked with recovery key. Your new password is active and the old recovery key was revoked.';
      notifyListeners();
      return true;
    } catch (e) {
      error = PyxisUiError.from(e);
      return false;
    } finally {
      progress = null;
      _setBusy(false);
    }
  }

  // ---- KDF benchmark, create, unlock, quick-unlock, lock -----------------

  Future<void> runKdfBenchmark() async {
    if (kdfEstimatesMs != null) return;
    try {
      final estimates = await backend.kdfBenchmark();
      kdfEstimatesMs = {
        for (final e in estimates) e.id: e.millis.toInt(),
      };
      notifyListeners();
    } catch (_) {
      // Non-fatal: UI stays functional without timing estimates.
    }
  }

  Future<void> refreshQuickStatus() async {
    if (!platformInfo.quickUnlock) return;
    try {
      quickStatus = await backend.quickStatus();
      notifyListeners();
    } catch (_) {
      quickStatus = null;
      notifyListeners();
    }
  }

  Future<bool> createVault({
    required String password,
    String? algorithm,
    String? strength,
    int? pageSize,
    int? pageCount,
  }) async {
    clearError();
    _setBusy(true);
    try {
      await backend.createVault(
        password: password,
        algorithm: algorithm,
        strength: strength,
        pageSize: pageSize,
        pageCount: pageCount,
      );
      await _enterUnlockedVault();
      return true;
    } catch (e) {
      error = PyxisUiError.from(e);
      return false;
    } finally {
      progress = null;
      _setBusy(false);
    }
  }

  Future<bool> unlockWithPassword(String password) async {
    clearError();
    _setBusy(true);
    try {
      await backend.unlock(password);
      await _enterUnlockedVault();
      return true;
    } catch (e) {
      error = PyxisUiError.from(e);
      return false;
    } finally {
      progress = null;
      _setBusy(false);
    }
  }

  Future<bool> unlockWithBiometrics() async {
    clearError();
    _setBusy(true);
    try {
      await backend.quickUnlock();
      await _enterUnlockedVault();
      return true;
    } catch (e) {
      error = PyxisUiError.from(e);
      await refreshQuickStatus();
      return false;
    } finally {
      progress = null;
      _setBusy(false);
    }
  }

  Future<void> _enterUnlockedVault() async {
    pendingKeyfileName = null;
    settings = backend.getSettings();
    autoLock.configure(
      autoLockMinutes: settings.autoLockMinutes,
      playbackKeepsUnlocked: settings.playbackKeepsUnlocked,
    );
    vaultInfo = await backend.vaultInfo();
    entryList = await backend.listEntries();
    sharedWaitingCount = await backend.sharedWaiting();
    screen = AppScreen.vault;
    autoLock.setUnlocked(true);
    if (platformInfo.quickUnlock) {
      unawaited(refreshQuickStatus());
    }
    notifyListeners();
  }

  Future<void> refreshVault() async {
    if (screen != AppScreen.vault) return;
    try {
      vaultInfo = await backend.vaultInfo();
      entryList = await backend.listEntries();
      notifyListeners();
    } catch (e) {
      final err = PyxisUiError.from(e);
      if (err.code == 'vault-locked' || err.code == 'locked') {
        await _handleLockedLocally();
      } else {
        error = err;
        notifyListeners();
      }
    }
  }

  Future<void> lockVault({String? reason, bool requirePassword = false}) async {
    autoLock.setUnlocked(false);
    unawaited(secureClipboard.clearNow());
    await audio.stopOnLock();
    await mediaSession?.onVaultLocked();
    mediaCache.clearOnLock();
    try {
      if (requirePassword && platformInfo.quickUnlock) {
        await backend.quickLockRequirePassword();
      } else {
        await backend.lock();
      }
    } catch (_) {
      // Fail closed locally regardless of backend error.
    }
    await _handleLockedLocally(reason: reason);
  }

  Future<void> _handleLockedLocally({String? reason}) async {
    autoLock.setUnlocked(false);
    unawaited(secureClipboard.clearNow());
    await audio.stopOnLock();
    await mediaSession?.onVaultLocked();
    mediaCache.clearOnLock();
    pendingKeyfileName = null;
    vaultInfo = null;
    entryList = null;
    progress = null;
    sharedWaitingCount = 0;
    dropOverlayVisible = false;
    _thumbVersions.clear();
    settings = backend.getSettings();
    screen = AppScreen.start;
    if (reason != null) {
      statusBanner = reason;
    }
    if (platformInfo.platform == 'android') {
      unawaited(refreshMobileVaults());
    }
    notifyListeners();
  }

  Future<void> saveSettings(FfiSettingsInput input) async {
    clearError();
    try {
      settings = await backend.saveSettings(input);
      autoLock.configure(
        autoLockMinutes: settings.autoLockMinutes,
        playbackKeepsUnlocked: settings.playbackKeepsUnlocked,
      );
      notifyListeners();
    } catch (e) {
      error = PyxisUiError.from(e);
      notifyListeners();
    }
  }

  void cancelOperation() {
    backend.cancelOperation();
  }

  Future<void> onAppPaused() async {
    await backend.onAppPaused();
  }

  Future<void> onAppResumed() async {
    final waiting = await backend.onAppResumed();
    if (waiting != sharedWaitingCount) {
      sharedWaitingCount = waiting;
      notifyListeners();
    }
  }

  @override
  void dispose() {
    unawaited(_eventSub?.cancel());
    secureClipboard.dispose();
    autoLock.dispose();
    audio.dispose();
    final media = mediaSession;
    mediaSession = null;
    if (media != null) {
      unawaited(media.dispose());
    }
    super.dispose();
  }
}
