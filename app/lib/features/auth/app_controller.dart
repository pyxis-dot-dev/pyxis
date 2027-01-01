import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart' show ThemeMode;
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/backend.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/progress.dart';
import 'package:pyxis/core/secure_clipboard.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/media/audio_controller.dart';
import 'package:pyxis/media/media_cache.dart';
import 'package:pyxis/media/media_session.dart';
import 'package:pyxis/features/auth/idle_controller.dart';
import 'package:pyxis/platform/pyxis_os.dart';
import 'package:pyxis/platform/pyxis_os_import.dart';
import 'package:pyxis/platform/pyxis_os_sticks.dart';
import 'package:pyxis/platform/pyxis_tv.dart';

enum AppScreen { start, unlock, create, vault }

class ProgressState {
  const ProgressState({
    required this.label,
    required this.done,
    required this.total,
    required this.cancellable,
    this.bytes = true,
    this.perSecond,
  });

  final String label;
  final int done;
  final int total;
  final bool cancellable;

  /// Whether [done] and [total] count bytes (else items: files, pages).
  final bool bytes;

  /// Recent speed in [done] units per second, when there is enough history
  /// to tell.
  final double? perSecond;

  double? get fraction => total > 0 ? (done / total).clamp(0.0, 1.0) : null;

  /// "1.20 GB of 100 GB (1%) · 95.0 MB/s · about 17 min left", or null for
  /// an open bar.
  String? get detail =>
      describeProgress(done, total, perSecond, bytes: bytes);
}

/// Top-level application state coordinator shared across all 4 UI slices.
class PyxisAppController extends ChangeNotifier {
  PyxisAppController(
    this.backend, {
    MediaMemoryCache? cache,
    SecureClipboardController? secureClipboard,
    int Function()? nowMs,
    @visibleForTesting MediaSession? mediaSession,
  }) : mediaCache = cache ?? MediaMemoryCache(),
       secureClipboard = secureClipboard ?? SecureClipboardController(),
       _nowMs = nowMs ?? (() => DateTime.now().millisecondsSinceEpoch) {
    appInfo = backend.appInfo();
    final rawPlatform = backend.platformInfo();
    platformInfo = isPyxisOs
        ? FfiPlatformInfo(
            platform: rawPlatform.platform,
            folderPicker: rawPlatform.folderPicker,
            addFolder: rawPlatform.addFolder,
            dropImport: rawPlatform.dropImport,
            export_: false,
            wipeOriginals: rawPlatform.wipeOriginals,
            deleteOriginals: rawPlatform.deleteOriginals,
            alwaysLockInBackground: rawPlatform.alwaysLockInBackground,
            saveToDevice: false,
            vaultsAnywhere: rawPlatform.vaultsAnywhere,
            quickUnlock: false,
          )
        : rawPlatform;
    settings = backend.getSettings();
    _syncThemeFromSettings();
    strengthChoices = backend.kdfPresets();

    autoLock = AutoLockController(
      onAutoLock: _lockAfterInactivity,
      nowMs: _nowMs,
    );
    autoLock.configure(
      autoLockMinutes: settings.autoLockMinutes,
      playbackKeepsUnlocked: settings.playbackKeepsUnlocked,
    );

    final handle = backend.rawHandle;
    audio = PyxisAudioController(
      handle: handle,
      onPlaybackActivity: () {
        if (settings.playbackKeepsUnlocked) {
          autoLock.recordActivity();
        }
      },
    );
    audio.addListener(_onAudioChanged);
    if (mediaSession != null) {
      this.mediaSession = mediaSession;
    } else if (handle != null) {
      this.mediaSession = MediaSession(
        handle: handle,
        cache: mediaCache,
        onVideoThumbReady: (entryId) {
          _thumbVersions[entryId] = (_thumbVersions[entryId] ?? 0) + 1;
          notifyListeners();
        },
        onPlaybackActivity: () {
          if (settings.playbackKeepsUnlocked) {
            autoLock.recordActivity();
          }
        },
        canGenerateVideoThumb: videoThumbEntryNameIfEligible,
      );
    }

    _eventSub = backend.subscribeEvents().listen(_onEvent);
    unawaited(refreshVaults());
  }

  final PyxisBackend backend;
  final MediaMemoryCache mediaCache;
  final SecureClipboardController secureClipboard;
  final int Function() _nowMs;
  MediaSession? mediaSession;
  late final PyxisAudioController audio;
  late final AutoLockController autoLock;
  bool _lastAudioPlaying = false;

  final StreamController<List<String>> _desktopDrops =
      StreamController<List<String>>.broadcast();
  Stream<List<String>> get desktopDrops => _desktopDrops.stream;

  late final FfiAppInfo appInfo;
  late final FfiPlatformInfo platformInfo;
  late FfiSettingsView settings;
  late final FfiStrengthChoices strengthChoices;

  AppScreen screen = AppScreen.start;
  FfiFolderInfo? pendingFolder;
  String? pendingKeyfileName;

  /// The start screen's vaults. pyxisOS keeps no such list (LAW-03.6).
  FfiVaultList vaultList = const FfiVaultList(
    state: 'off',
    lockWithVault: false,
    vaults: [],
  );

  /// Whether [vaultList] has been read.
  bool vaultListLoaded = false;

  /// Quick unlock of the list. Null if there is none on this device, or if
  /// the list has no password.
  FfiQuickStatus? listQuickStatus;
  FfiVaultInfo? vaultInfo;
  FfiEntryList? entryList;
  FfiQuickStatus? quickStatus;
  Map<String, int>? kdfEstimatesMs;

  PyxisUiError? error;
  String? statusBanner;
  ProgressState? progress;
  final ProgressRateTracker _progressRate = ProgressRateTracker();
  int? _progressClearedAtMs;
  ProgressState? _lastClearedProgress;
  static const int _staleProgressWindowMs = 150;

  /// With a vault that another app has, a preview can take long. More at once
  /// would leave no worker for what the user opens.
  static const int _remoteThumbLoads = 3;
  int sharedWaitingCount = 0;

  /// Another program (a sync app) replaced the open vault's files. Nothing
  /// more can be saved until the vault is locked and unlocked again.
  bool vaultReplaced = false;

  /// Damaged pages of the open vault that were repaired, and that could not be,
  /// since the user was last told.
  int repairedPages = 0;
  int lostPages = 0;

  /// Where [keepOpenVersion] copied the version that is open here.
  String? keptVersionPath;
  bool busy = false;
  bool dropOverlayVisible = false;
  bool dropAccepted = false;
  PyxisThemeMode themeMode = PyxisThemeMode.dark;
  PyxisDarkSurface darkSurface = PyxisDarkSurface.midnight;
  PyxisLightSurface lightSurface = PyxisLightSurface.daylight;
  PyxisAccentPreset accentPreset = PyxisAccentPreset.blue;
  String? customAccentHex;
  PyxisUiDensity uiDensity = PyxisUiDensity.comfortable;
  PyxisTextScale textScale = PyxisTextScale.normal;
  bool reducedMotion = false;

  /// Backwards-compatible alias for the active dark surface.
  PyxisDarkSurface get surfaceTheme => darkSurface;

  ThemeMode get flutterThemeMode => switch (themeMode) {
    PyxisThemeMode.dark => ThemeMode.dark,
    PyxisThemeMode.light => ThemeMode.light,
    PyxisThemeMode.system => ThemeMode.system,
  };

  double get textScaleFactor => textScale.factor;

  void _syncThemeFromSettings() {
    themeMode = PyxisThemeMode.parse(settings.themeMode) ?? PyxisThemeMode.dark;
    darkSurface =
        PyxisDarkSurface.parse(settings.darkSurface) ??
        PyxisDarkSurface.midnight;
    lightSurface =
        PyxisLightSurface.parse(settings.lightSurface) ??
        PyxisLightSurface.daylight;
    accentPreset =
        PyxisAccentPreset.parse(settings.accentPreset) ??
        PyxisAccentPreset.blue;
    customAccentHex =
        PyxisPalette.colorFromHex(settings.customAccentHex) == null
        ? null
        : settings.customAccentHex;
    uiDensity =
        PyxisUiDensity.parse(settings.uiDensity) ?? PyxisUiDensity.comfortable;
    textScale =
        PyxisTextScale.parse(settings.textScale) ?? PyxisTextScale.normal;
    reducedMotion = settings.reducedMotion;
  }

  /// All current settings, with the in-memory appearance values filled in.
  /// Sending every field keeps one setter from clobbering the others.
  FfiSettingsInput _currentSettingsInput() => FfiSettingsInput(
    autoLockMinutes: settings.autoLockMinutes,
    lockWhenHidden: settings.lockWhenHidden,
    playbackKeepsUnlocked: settings.playbackKeepsUnlocked,
    rememberLastVault: settings.rememberLastVault,
    wipeAfterImport: settings.wipeAfterImport,
    containerGrow: settings.containerGrow,
    deleteAfterImport: settings.deleteAfterImport,
    deleteForGood: settings.deleteForGood,
    themeMode: themeMode.id,
    darkSurface: darkSurface.id,
    lightSurface: lightSurface.id,
    accentPreset: accentPreset.id,
    // An empty string clears the stored custom color; null would leave it.
    customAccentHex: customAccentHex ?? '',
    uiDensity: uiDensity.id,
    textScale: textScale.id,
    reducedMotion: reducedMotion,
  );

  /// Serialized appearance saves. Each save carries the state snapshot taken
  /// when its setter ran — the user's actual choice — and is only SENT after
  /// the previous save finished, so saves always hit the backend in tap
  /// order and the final persisted state is the newest tap's.
  Future<void>? _appearanceSave;

  /// Monotonic id of the newest appearance save. Only the newest save's
  /// response is applied: when tap A finishes while tap B is still queued,
  /// A's older response is skipped instead of briefly flashing the theme
  /// back to A for a frame before B lands.
  int _appearanceSaveGen = 0;

  /// Set in [dispose]: a save that is still queued (or in flight) must never
  /// write to a dead notifier afterwards.
  bool _disposed = false;

  /// Completes when every appearance save queued so far has finished.
  /// Production code never awaits this; tests drain the save queue with it.
  @visibleForTesting
  Future<void> get appearanceSavesDone =>
      _appearanceSave ?? Future<void>.value();

  void _persistAppearance() {
    // Snapshot at tap time: this input is exactly what the user chose.
    final input = _currentSettingsInput();
    final gen = ++_appearanceSaveGen;
    _appearanceSave = _appearanceSave == null
        ? _saveAppearance(input, gen)
        : _appearanceSave!.then((_) => _saveAppearance(input, gen));
  }

  Future<void> _saveAppearance(FfiSettingsInput input, int gen) async {
    if (_disposed) return;
    try {
      final view = await backend.saveSettings(input);
      // Skip if a newer tap superseded this save, or if the controller was
      // disposed while it was in flight.
      if (_disposed || gen != _appearanceSaveGen) return;
      settings = view;
      _syncThemeFromSettings();
      notifyListeners();
    } catch (e) {
      if (_disposed || gen != _appearanceSaveGen) return;
      error = PyxisUiError.from(e);
      notifyListeners();
    }
  }

  void setThemeMode(PyxisThemeMode next) {
    if (themeMode == next) return;
    themeMode = next;
    notifyListeners();
    _persistAppearance();
  }

  void setDarkSurface(PyxisDarkSurface next) {
    if (darkSurface == next) return;
    darkSurface = next;
    notifyListeners();
    _persistAppearance();
  }

  void setLightSurface(PyxisLightSurface next) {
    if (lightSurface == next) return;
    lightSurface = next;
    notifyListeners();
    _persistAppearance();
  }

  /// Backwards-compatible setter for the dark surface.
  void setSurfaceTheme(PyxisDarkSurface next) => setDarkSurface(next);

  void toggleAmoledTheme() {
    if (themeMode == PyxisThemeMode.light) {
      themeMode = PyxisThemeMode.dark;
    }
    darkSurface = darkSurface == PyxisDarkSurface.amoled
        ? PyxisDarkSurface.midnight
        : PyxisDarkSurface.amoled;
    notifyListeners();
    _persistAppearance();
  }

  void setAccentPreset(PyxisAccentPreset next) {
    if (accentPreset == next && customAccentHex == null) return;
    accentPreset = next;
    customAccentHex = null;
    notifyListeners();
    _persistAppearance();
  }

  /// Sets a custom `#RRGGBB` accent, or clears it back to [accentPreset]
  /// when [hex] is null/empty. Returns false for a malformed value.
  bool setCustomAccentHex(String? hex) {
    final trimmed = hex?.trim() ?? '';
    if (trimmed.isEmpty) {
      if (customAccentHex == null) return true;
      customAccentHex = null;
      notifyListeners();
      _persistAppearance();
      return true;
    }
    if (PyxisPalette.colorFromHex(trimmed) == null) return false;
    customAccentHex = trimmed.toUpperCase();
    notifyListeners();
    _persistAppearance();
    return true;
  }

  void setUiDensity(PyxisUiDensity next) {
    if (uiDensity == next) return;
    uiDensity = next;
    notifyListeners();
    _persistAppearance();
  }

  void setTextScale(PyxisTextScale next) {
    if (textScale == next) return;
    textScale = next;
    notifyListeners();
    _persistAppearance();
  }

  void setReducedMotion(bool next) {
    if (reducedMotion == next) return;
    reducedMotion = next;
    notifyListeners();
    _persistAppearance();
  }

  void resetAppearanceToDefaults() {
    themeMode = PyxisThemeMode.dark;
    darkSurface = PyxisDarkSurface.midnight;
    lightSurface = PyxisLightSurface.daylight;
    accentPreset = PyxisAccentPreset.blue;
    customAccentHex = null;
    uiDensity = PyxisUiDensity.comfortable;
    textScale = PyxisTextScale.normal;
    reducedMotion = false;
    notifyListeners();
    _persistAppearance();
  }

  final Map<String, int> _thumbVersions = {};
  StreamSubscription<PyxisEvent>? _eventSub;

  int thumbVersion(String entryId) => _thumbVersions[entryId] ?? 0;

  /// Whether the open vault accepts automatic video thumbnail generation
  /// (unlocked, writable, local, and not running on Android TV).
  bool get canAutoGenerateVideoThumbs {
    final info = vaultInfo;
    if (screen != AppScreen.vault || info == null) return false;
    if (info.readOnly || info.remote || isPyxisTvActive) return false;
    return true;
  }

  /// Returns the entry's filename if [entryId] is eligible for automatic video
  /// thumbnail generation, or `null` if generation must be skipped.
  String? videoThumbEntryNameIfEligible(String entryId) {
    if (!canAutoGenerateVideoThumbs) return null;
    final entries = entryList?.entries;
    if (entries == null) return null;
    for (final entry in entries) {
      if (entry.id == entryId) {
        return entry.kind == 'video' ? entry.name : null;
      }
    }
    return null;
  }

  /// Enqueues any newly imported video entries (not in [previousIds]) for
  /// background thumbnail generation when the open vault is writable and local.
  void enqueueVideoThumbsForNewEntries(Set<String> previousIds) {
    final thumbs = mediaSession?.videoThumbs;
    if (thumbs == null || !canAutoGenerateVideoThumbs) return;
    for (final entry in entryList?.entries ?? const <FfiEntryInfo>[]) {
      if (entry.kind == 'video' && !previousIds.contains(entry.id)) {
        thumbs.enqueue(entry.id);
      }
    }
  }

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

  /// Clears previously failed video thumbnail jobs and bumps their cache
  /// versions so the gallery retries them (e.g. after growing a full vault).
  void retryFailedVideoThumbs() {
    final retried = [
      ...?mediaSession?.videoThumbs.resetFailed(),
      ...?mediaSession?.pictureThumbs.resetFailed(),
    ];
    if (retried.isEmpty) return;
    for (final entryId in retried) {
      mediaCache.evict(entryId, thumb: true, full: false);
      _thumbVersions[entryId] = (_thumbVersions[entryId] ?? 0) + 1;
    }
    notifyListeners();
  }

  /// Any file may have other contents now: loads the pictures and the file
  /// list again, and stops the music.
  Future<void> reloadAfterMerge() async {
    await audio.stop();
    mediaSession?.videoThumbs.resetFailed();
    mediaSession?.pictureThumbs.resetFailed();
    mediaCache.clearOnLock();
    for (final entry in entryList?.entries ?? const <FfiEntryInfo>[]) {
      _thumbVersions[entry.id] = (_thumbVersions[entry.id] ?? 0) + 1;
    }
    await refreshVault();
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

  void _onAudioChanged() {
    final playing = audio.isPlaying;
    if (playing == _lastAudioPlaying) return;
    _lastAudioPlaying = playing;
    autoLock.setPlayingSource('audio', playing);
  }

  /// Desktop OS drag-hover entered the window (no paths available yet).
  void onDesktopDropHover() {
    if (!platformInfo.dropImport || isPyxisOs) return;
    final accepted =
        screen == AppScreen.start ||
        screen == AppScreen.vault && !(vaultInfo?.readOnly ?? false);
    if (!dropOverlayVisible || dropAccepted != accepted) {
      dropOverlayVisible = true;
      dropAccepted = accepted;
      notifyListeners();
    }
  }

  /// Desktop OS drag left or was cancelled outside the window.
  void onDesktopDropLeave() {
    backend.onDragDrop('leave', const []);
    if (dropOverlayVisible) {
      dropOverlayVisible = false;
      notifyListeners();
    }
  }

  /// Desktop OS files were dropped onto the window.
  void onDesktopDrop(List<String> paths) {
    if (dropOverlayVisible) {
      dropOverlayVisible = false;
      notifyListeners();
    }
    if (!platformInfo.dropImport || isPyxisOs || paths.isEmpty) return;
    if (screen == AppScreen.start) {
      unawaited(_vaultsDropped(paths));
      return;
    }
    if (screen != AppScreen.vault || (vaultInfo?.readOnly ?? false)) return;
    backend.onDragDrop('drop', paths);
    if (!_desktopDrops.isClosed) {
      _desktopDrops.add(paths);
    }
  }

  /// For what may have shown a progress bar, when it has finished. Does
  /// nothing if it was refused because of another operation: the bar, and its
  /// Cancel button, belong to that one.
  void clearProgress() {
    if (!backend.isOperationRunning()) _hideProgress();
  }

  /// Hides the progress bar of an operation that has finished and records a
  /// short suppression window so trailing buffered stream events from the
  /// just-finished operation cannot resurrect a stuck progress bar.
  void _hideProgress() {
    final hadProgress = progress != null;
    if (progress != null) {
      _lastClearedProgress = progress;
    }
    _progressClearedAtMs = _nowMs();
    progress = null;
    _progressRate.reset();
    if (hadProgress) {
      notifyListeners();
    }
  }

  bool _isStaleProgressEvent(String label, int done, int total) {
    final clearedAt = _progressClearedAtMs;
    if (clearedAt == null) return false;
    final elapsed = _nowMs() - clearedAt;
    if (elapsed < 0 || elapsed >= _staleProgressWindowMs) {
      _progressClearedAtMs = null;
      _lastClearedProgress = null;
      return false;
    }
    // A 100% completion event arriving right after the operation already
    // finished and cleared the bar is always stale.
    if (total > 0 && done >= total) {
      return true;
    }
    // A duplicate/trailing update from the exact same finished operation.
    final prev = _lastClearedProgress;
    if (prev != null &&
        label == prev.label &&
        total == prev.total &&
        done >= prev.done) {
      return true;
    }
    // Genuine new operation started immediately after: lift suppression.
    _progressClearedAtMs = null;
    _lastClearedProgress = null;
    return false;
  }

  void _onEvent(PyxisEvent event) {
    event.when(
      progress: (label, done, total, cancellable, bytes) {
        final d = done.toInt();
        final t = total.toInt();
        // The backend ends an operation with an empty 0/0 update: hide the
        // bar instead of leaving an empty one on screen.
        if (label.isEmpty && t == 0) {
          _hideProgress();
          return;
        }
        if (_isStaleProgressEvent(label, d, t)) {
          return;
        }
        progress = ProgressState(
          label: label,
          done: d,
          total: t,
          cancellable: cancellable,
          bytes: bytes,
          perSecond: _progressRate.update(d, t),
        );
        notifyListeners();
      },
      windowHidden: () {
        if (settings.lockWhenHidden) {
          unawaited(_lockEverything('Locked when window was hidden.'));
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
      vaultFileReplaced: () {
        // A late one, sent while the vault was being locked, is not about
        // the vault that is opened next.
        if (vaultReplaced || screen != AppScreen.vault) return;
        vaultReplaced = true;
        notifyListeners();
      },
      vaultRepaired: (pages, lost) {
        if (screen != AppScreen.vault) return;
        repairedPages += pages.toInt();
        lostPages = lost.toInt();
        notifyListeners();
      },
    );
  }

  void dismissRepairs() {
    repairedPages = lostPages = 0;
    notifyListeners();
  }

  /// Keeps the version of the vault that is open here as a new vault, after
  /// another program replaced the vault's files.
  Future<void> keepOpenVersion({bool choosePlace = false}) async {
    clearError();
    _setBusy(true);
    try {
      final path = await backend.saveOpenVersion(choosePlace: choosePlace);
      if (path != null && vaultReplaced) keptVersionPath = path;
    } catch (e) {
      // Locked meanwhile: the start screen has nothing to say about it.
      if (vaultReplaced) error = PyxisUiError.from(e);
    } finally {
      progress = null;
      _setBusy(false);
    }
  }

  // ---- Start screen & vault selection ------------------------------------

  /// Goes up with every look at the list, so that a slow one doesn't replace
  /// what a later one found, or show a list that was locked since.
  int _vaultListLook = 0;

  bool get listIsLocked => vaultList.state == 'locked';
  bool get listIsUnlocked => vaultList.state == 'unlocked';

  Future<void> refreshVaults() async {
    if (isPyxisOs) return;
    final look = ++_vaultListLook;
    try {
      final list = await backend.listVaults();
      final quick = platformInfo.quickUnlock && list.state != 'off'
          ? await backend.listQuickStatus()
          : null;
      if (_disposed || look != _vaultListLook) return;
      vaultList = list;
      vaultListLoaded = true;
      listQuickStatus = quick;
    } catch (e) {
      if (_disposed || look != _vaultListLook) return;
      error = PyxisUiError.from(e);
    }
    // An open list is locked after inactivity, like a vault.
    final unlocked = screen == AppScreen.vault || listIsUnlocked;
    if (autoLock.isUnlocked != unlocked) autoLock.setUnlocked(unlocked);
    notifyListeners();
  }

  /// Does something with the list and shows it again. Whether it worked; if
  /// not, [error] says why, unless the user cancelled it.
  Future<bool> _withVaultList(Future<void> Function() action) async {
    clearError();
    statusBanner = null;
    _setBusy(true);
    var done = false;
    try {
      await action();
      done = true;
    } catch (e) {
      _setErrorUnlessCancelled(e);
    }
    // Also if it failed: the list may be another one now.
    final failed = error;
    await refreshVaults();
    error = failed ?? error;
    settings = backend.getSettings();
    clearProgress();
    _setBusy(false);
    return done;
  }

  Future<bool> addExistingVault() =>
      _withVaultList(() => backend.addExistingVault());

  /// Folders that were dropped on the start screen. With nothing to add them
  /// to, one is opened.
  Future<void> _vaultsDropped(List<String> paths) async {
    if (busy) return;
    if (listIsLocked || !settings.rememberLastVault) {
      if (paths.length > 1) {
        setError('Drop one vault at a time.');
        return;
      }
      clearError();
      try {
        await _openFolderInfo(await backend.selectFolderPath(paths.single));
      } catch (e) {
        setError(e);
      }
      return;
    }
    await _withVaultList(() async {
      for (final path in paths) {
        await backend.addVaultPath(path);
      }
    });
  }

  Future<bool> forgetVault(String id) =>
      _withVaultList(() => backend.forgetVault(id));

  Future<bool> forgetAllVaults() => _withVaultList(backend.forgetAllVaults);

  Future<bool> locateVault(String id) =>
      _withVaultList(() => backend.locateVault(id));

  Future<bool> pinVault(String id, {required bool pinned}) =>
      _withVaultList(() => backend.pinVault(id, pinned: pinned));

  Future<bool> setVaultLabel(String id, String label) =>
      _withVaultList(() => backend.setVaultLabel(id, label));

  Future<bool> deleteVault(FfiVaultItem vault, String folderName) =>
      _withVaultList(() async {
        final folderGone = await backend.deleteVault(
          vault.id,
          folderName: folderName,
        );
        statusBanner = folderGone
            ? 'The vault "${vault.name}" was deleted.'
            : 'The vault "${vault.name}" was deleted. Its folder has other '
                  'files in it and was kept.';
      });

  Future<bool> moveVault(String id) => _withVaultList(() async {
    final moved = await backend.moveVault(id);
    if (moved == null) return;
    statusBanner = moved.oldLeft
        ? 'Vault moved to ${moved.place}. Old copy could not be removed automatically.'
        : 'Vault moved to ${moved.place}.';
  });

  // ---- A password for the list -------------------------------------------

  Future<bool> unlockList(String password) =>
      _withVaultList(() => backend.listLockUnlock(password));

  Future<bool> unlockListWithBiometrics() =>
      _withVaultList(backend.listQuickUnlock);

  Future<void> lockList({String? reason}) async {
    // Gone from the screen at once, whatever else happens.
    _vaultListLook++;
    if (listIsUnlocked) {
      vaultList = FfiVaultList(
        state: 'locked',
        lockWithVault: vaultList.lockWithVault,
        vaults: const [],
      );
    }
    statusBanner = reason;
    notifyListeners();
    await backend.listLockNow();
    settings = backend.getSettings();
    await refreshVaults();
  }

  Future<bool> enableListLock(String password) =>
      _withVaultList(() => backend.listLockEnable(password));

  Future<bool> changeListPassword({
    required String old,
    required String new_,
  }) => _withVaultList(
    () => backend.listLockChangePassword(old: old, new_: new_),
  );

  Future<bool> disableListLock() => _withVaultList(backend.listLockDisable);

  Future<bool> resetList() => _withVaultList(backend.listLockReset);

  Future<bool> setLockListWithVault(bool enabled) =>
      _withVaultList(() => backend.listLockSetWithVault(enabled: enabled));

  Future<bool> enableListQuickUnlock(String password) =>
      _withVaultList(() => backend.listQuickEnable(password));

  Future<bool> disableListQuickUnlock() =>
      _withVaultList(backend.listQuickDisable);

  Future<void> _lockAfterInactivity() =>
      _lockEverything('Auto-locked after inactivity.');

  /// Counts the locks, for what was asked of the vault before one.
  int _locks = 0;

  final Set<Future<bool> Function()> _unsavedWork = {};
  String? _unsavedNotice;
  Future<void>? _pausing;

  /// The longest that Lock waits for an open note to be kept.
  static const Duration kKeepUnsavedLimit = Duration(seconds: 3);

  /// [keep] is called before the vault locks. It saves what an editor has not
  /// saved yet, and says whether there was anything. Returns how to stop that.
  VoidCallback keepBeforeLock(Future<bool> Function() keep) {
    _unsavedWork.add(keep);
    return () => _unsavedWork.remove(keep);
  }

  /// Locking goes on whatever happens here, and does not wait long for it.
  Future<void> _keepUnsavedWork() async {
    if (screen != AppScreen.vault || _unsavedWork.isEmpty) return;
    try {
      final kept = await Future.wait([
        for (final keep in _unsavedWork.toList()) keep(),
      ]).timeout(kKeepUnsavedLimit);
      if (kept.contains(true)) {
        _unsavedNotice =
            'The unsaved changes to your note are in a new file next to it.';
      }
    } catch (_) {
      _unsavedNotice = 'The unsaved changes to your note could not be kept.';
    }
  }

  @visibleForTesting
  Future<void> keepUnsavedWorkForTest() => _keepUnsavedWork();

  /// The open vault, and the list.
  Future<void> _lockEverything(String reason) async {
    if (screen == AppScreen.vault) await lockVault(reason: reason);
    if (listIsUnlocked) await lockList(reason: reason);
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

  Future<void> openKnownVault(String id) async {
    clearError();
    try {
      final info = await backend.openKnownVault(id);
      await _openFolderInfo(info);
    } catch (e) {
      error = PyxisUiError.from(e);
      // Perhaps its folder is gone, which the list then says.
      await refreshVaults();
    }
  }

  /// Applies a folder info already resolved by a TV remote/USB picker and
  /// transitions to the unlock screen.
  Future<void> openResolvedFolder(FfiFolderInfo info) async {
    clearError();
    await _openFolderInfo(info);
  }

  /// Opens a direct remote vault profile (Android TV) by syncing its mirror
  /// and moving to the unlock screen. False if that failed: see [error].
  Future<bool> selectDirectRemoteVault(
    String profileId, {
    String? serverCredential,
  }) => _selectOnTv(
    () => backend.directRemoteSelect(
      profileId: profileId,
      serverCredential: serverCredential,
    ),
  );

  /// The same for a vault on a USB drive.
  Future<bool> selectUsbVault(String path) =>
      _selectOnTv(() => backend.selectFolderPath(path));

  Future<bool> _selectOnTv(Future<FfiFolderInfo> Function() select) async {
    clearError();
    _setBusy(true);
    try {
      await _openFolderInfo(await select());
      return true;
    } catch (e) {
      _setErrorUnlessCancelled(e);
      return false;
    } finally {
      clearProgress();
      _setBusy(false);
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

  /// Android: lets the user choose a vault that another app has.
  Future<void> pickRemoteVault() async {
    clearError();
    _setBusy(true);
    try {
      final picked = await backend.pickRemoteVault();
      if (picked != null) await _openFolderInfo(picked);
    } catch (e) {
      _setErrorUnlessCancelled(e);
    } finally {
      clearProgress();
      _setBusy(false);
    }
  }

  /// How often [refreshRemote] has worked. What shows the state of the vault
  /// looks again when this changes.
  int remoteLooks = 0;

  /// Shows what other devices have saved in the open vault since, if another
  /// app has it.
  Future<void> refreshRemote() async {
    clearError();
    _setBusy(true);
    try {
      await backend.refreshRemote();
      if (screen != AppScreen.vault) return;
      remoteLooks++;
      await reloadAfterMerge();
    } catch (e) {
      if (screen == AppScreen.vault) _setErrorUnlessCancelled(e);
    } finally {
      clearProgress();
      _setBusy(false);
    }
  }

  void _setErrorUnlessCancelled(Object raw) {
    final e = PyxisUiError.from(raw);
    if (e.code != 'cancelled') error = e;
  }

  Future<void> _keyfileCleared = Future.value();

  Future<void> _openFolderInfo(FfiFolderInfo info) async {
    pendingFolder = info;
    pendingKeyfileName = null;
    quickStatus = null;
    _keyfileCleared = backend.clearPendingKeyfile().catchError((_) {});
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

  // ---- pyxisOS: vaults on USB sticks through pyxis-sysd (F9) -------------

  /// The vault picked on a stick, waiting for its password.
  PyxisOsVault? osVault;

  /// The anti-evil-maid phrase for [osVault] (LAW-04.6), once sysd answered.
  PhraseResult? osPhrase;

  /// The volume whose vault folder is writable now (LAW-03.4), if any.
  String? osExposedUuid;

  /// Mounted removable volumes last seen on the pyxisOS start screen (F7 / F8).
  List<PyxisOsVolume> osVolumes = const [];

  /// Open [vault] on its read-only mount and ask sysd for its phrase.
  Future<void> openOsVault(PyxisOsVault vault) async {
    clearError();
    osVault = vault;
    osPhrase = null;
    try {
      final info = await backend.selectFolderPath(vault.readOnlyPath);
      await _openFolderInfo(info);
    } catch (e) {
      osVault = null;
      error = PyxisUiError.from(e);
      notifyListeners();
      return;
    }
    final phrase = await showPhrase(vault);
    if (identical(osVault, vault)) {
      osPhrase = phrase;
      notifyListeners();
    }
  }

  /// LAW-03.4 with the owner's F9 decision: the password is checked against
  /// the read-only copy first; only then does the folder become writable.
  Future<void> _unlockOnPyxisOs(PyxisOsVault vault, String password) async {
    await backend.verifyPasswordReadonly(password);
    try {
      final writable = await exposeVault(vault);
      osExposedUuid = vault.uuid;
      await backend.unlockVerified(writable);
    } catch (_) {
      backend.forgetVerified();
      osExposedUuid = null;
      await lockSession();
      rethrow;
    }
  }

  /// Make a new, empty vault folder [name] on [volume] writable, then show
  /// the create screen for it. Locking or going back ends the exposure.
  Future<void> createOsVault(PyxisOsVolume volume, String name) async {
    clearError();
    final vault = PyxisOsVault(
      device: volume.device,
      uuid: volume.uuid,
      directory: name,
      filesystem: volume.filesystem,
    );
    try {
      final writable = await exposeVault(vault, create: true);
      osExposedUuid = vault.uuid;
      osVault = vault;
      osPhrase = null;
      final info = await backend.selectFolderPath(writable);
      await _openFolderInfo(info);
    } catch (e) {
      osVault = null;
      osExposedUuid = null;
      await lockSession();
      error = PyxisUiError.from(e);
      notifyListeners();
    }
  }

  /// LAW-04.6 / LAW-00.5: seal [phrase] to this PC and keep it next to the
  /// open vault. Only while a vault on a stick is unlocked.
  Future<void> saveOsPhrase(String phrase) async {
    final uuid = osExposedUuid;
    if (uuid == null) {
      throw const SysdError('not_found', 'No vault on a stick is open.');
    }
    await savePhrase(uuid, phrase);
  }

  /// F7 / LAW-03.4: import a vault from removable medium [source] (read-only
  /// mount) into a new folder [targetName] on another writable removable
  /// [targetVolume] by copying only ciphertext (`vault.pxh`, `vault.pxc`).
  ///
  /// Keeps the owner's F9 rule: [password] is verified against the read-only
  /// copy first; on a wrong password nothing reaches `pyxis-sysd`.
  ///
  /// The optional [sourcePathOverride], [vaultRootOverride], [sysd], and
  /// [copyCiphertext] hooks are for tests only and are ignored in release
  /// builds.
  Future<bool> importOsVault({
    required PyxisOsVault source,
    required PyxisOsVolume targetVolume,
    required String targetName,
    required String password,
    String? sourcePathOverride,
    String? vaultRootOverride,
    SysdCaller? sysd,
    VaultCiphertextCopier? copyCiphertext,
  }) async {
    clearError();
    final cleanName = targetName.trim();
    if (!isValidVaultDirectoryName(cleanName)) {
      error = PyxisUiError(
        code: 'invalid-input',
        message: 'Choose a valid vault folder name.',
        hint: 'Use a single folder name without slashes or hidden control characters.',
      );
      notifyListeners();
      return false;
    }
    if (!targetVolume.writable ||
        !isValidVaultDirectoryName(targetVolume.uuid) ||
        targetVolume.uuid == source.uuid ||
        targetVolume.device == source.device) {
      error = PyxisUiError(
        code: 'invalid-input',
        message: 'Pick another writable USB stick (FAT32 or exFAT).',
      );
      notifyListeners();
      return false;
    }
    if (password.isEmpty) {
      error = PyxisUiError(
        code: 'invalid-input',
        message: 'Type the source vault password.',
      );
      notifyListeners();
      return false;
    }

    _setBusy(true);
    final callSysd = kReleaseMode ? sysdCall : (sysd ?? sysdCall);
    final copier = kReleaseMode
        ? copyVaultCiphertext
        : (copyCiphertext ?? copyVaultCiphertext);
    final vaultRoot = kReleaseMode
        ? kPyxisOsVaultsRoot
        : (vaultRootOverride ?? kPyxisOsVaultsRoot);
    var sessionUnlocked = false;
    var backendUnlocked = false;
    var copyCompleted = false;
    String? exposedUuid;
    String? writablePath;

    try {
      final sourcePath = kReleaseMode
          ? source.readOnlyPath
          : (sourcePathOverride ?? source.readOnlyPath);

      // Step 1 (F9): verify password against the read-only copy on stick A.
      // Nothing is written and nothing reaches sysd if this fails.
      await backend.selectFolderPath(sourcePath);
      await backend.verifyPasswordReadonly(password);

      // Validate source files on stick A before unlocking the session or
      // creating a folder on stick B.
      final expectedHeader = await readRegularSourceHeader(sourcePath);

      // Step 2: unlock session and expose the new target folder on stick B.
      await callSysd({'op': 'session_unlock'});
      sessionUnlocked = true;

      final reply = await callSysd(
        {
          'op': 'vault_expose',
          'device': targetVolume.device,
          'uuid': targetVolume.uuid,
          'directory': cleanName,
          'create': true,
        },
        timeout: const Duration(seconds: 60),
      );
      final exposedReplyUuid = reply['uuid'];
      if (exposedReplyUuid is! String || exposedReplyUuid.isEmpty) {
        throw const SysdError('invalid_reply', 'pyxisOS gave an invalid answer.');
      }
      // Record the UUID sysd actually exposed before validating it, so the
      // failure path releases the real exposure if the stick changed.
      exposedUuid = exposedReplyUuid;
      if (exposedReplyUuid != targetVolume.uuid) {
        throw const PyxisOsImportError(
          'The target stick changed; nothing was copied.',
          code: 'vault-changed',
        );
      }

      final expectedMountPoint = '$vaultRoot/${targetVolume.uuid}';
      final mountPoint = reply['mount_point'];
      if (mountPoint is! String || mountPoint != expectedMountPoint) {
        throw const SysdError('invalid_reply', 'pyxisOS gave an invalid answer.');
      }

      writablePath = mountPoint;
      osExposedUuid = targetVolume.uuid;
      osVault = PyxisOsVault(
        device: targetVolume.device,
        uuid: targetVolume.uuid,
        directory: cleanName,
        filesystem: targetVolume.filesystem,
      );
      osPhrase = null;

      // Step 3: copy ONLY ciphertext files (vault.pxh, vault.pxc) into the
      // exposed folder on B, verify header byte-for-byte and copied sizes.
      progress = const ProgressState(
        label: 'Importing vault…',
        done: 0,
        total: 0,
        cancellable: false,
      );
      notifyListeners();
      await copier(
        sourceDir: sourcePath,
        destDir: mountPoint,
        expectedHeader: expectedHeader,
        onProgress: (done, total) {
          progress = ProgressState(
            label: 'Importing vault…',
            done: done,
            total: total,
            cancellable: false,
          );
          notifyListeners();
        },
      );
      copyCompleted = true;

      // Step 4: open the imported vault on B with the already-derived key.
      await backend.unlockVerified(mountPoint);
      backendUnlocked = true;
      await _enterUnlockedVault();
      statusBanner =
          'Vault imported to the other USB stick. Save a phrase for this PC in Settings if you use one.';
      notifyListeners();
      return true;
    } catch (e) {
      backend.forgetVerified();
      if (backendUnlocked) {
        try {
          await backend.lock();
        } catch (_) {}
      }
      // Remove copied files BEFORE releasing the exposure, only once the copy
      // itself completed (i.e. when unlockVerified or entering the vault
      // failed). copyVaultCiphertext already cleans up its own partial writes
      // and never deletes files in a destination that was already non-empty.
      if (copyCompleted && writablePath != null) {
        await cleanupImportedVaultContents(writablePath);
      }
      osExposedUuid = null;
      osVault = null;
      osPhrase = null;
      if (exposedUuid != null) {
        try {
          await releaseVaultExposure(exposedUuid, call: callSysd);
        } catch (_) {}
      }
      if (sessionUnlocked) {
        try {
          await callSysd(
            {'op': 'session_lock'},
            timeout: const Duration(seconds: 30),
          );
        } catch (_) {}
      }
      error = _importErrorToUi(e);
      notifyListeners();
      return false;
    } finally {
      clearProgress();
      _setBusy(false);
    }
  }

  PyxisUiError _importErrorToUi(Object raw) {
    if (raw is PyxisUiError || raw is FfiError) {
      return PyxisUiError.from(raw);
    }
    if (raw is PyxisOsImportError) {
      return PyxisUiError(code: raw.code, message: raw.message);
    }
    if (raw is SysdError) {
      return PyxisUiError(message: raw.message);
    }
    return PyxisUiError(
      message: 'pyxisOS could not import the vault. Try again.',
    );
  }

  /// F8 / LAW-03.4: recover a (possibly degraded) vault from removable medium
  /// [source] (read-only mount) into a new empty folder [targetName] on
  /// writable removable [targetVolume] (either the same stick or a second
  /// stick).
  ///
  /// Runs in order:
  /// 1. verifies [sourcePassword] against the read-only source before closing
  ///    the open session or calling `pyxis-sysd` (wrong password leaves the
  ///    open vault untouched);
  /// 2. closes the open degraded session if any (without locking sysd yet);
  /// 3. releases any active exposure (`vault_release`) so two sticks are never
  ///    writable at once and the damaged source stick returns to read-only;
  ///    for a second-stick target where the source was just released, calls
  ///    `device_mount` on the source device so `/run/pyxis/mounts/<source uuid>`
  ///    is a plain read-only mount again;
  /// 4. calls `session_unlock` if the sysd session is not already unlocked;
  /// 5. calls `vault_expose {device, directory, create: true}` on
  ///    [targetVolume];
  /// 6. calls [PyxisBackend.recoverContainerIntoDir] from the read-only source
  ///    mount into the newly exposed writable folder, then opens the recovered
  ///    vault the way F9 opens a vault after expose.
  ///
  /// On any failure after the pre-check, drops any verified key, cleans up
  /// created target files only if recovery itself completed, releases any new
  /// exposure, attempts `session_lock`, and clears local session state.
  /// Returns the [FfiSalvageView] summary on success, or `null` on failure
  /// (with [error] set).
  ///
  /// The optional [sourcePathOverride], [vaultRootOverride], and [sysd] hooks
  /// are for tests only and are ignored in release builds.
  Future<FfiSalvageView?> recoverOsVault({
    required PyxisOsVault source,
    required PyxisOsVolume targetVolume,
    required String targetName,
    required String sourcePassword,
    required String destPassword,
    bool includePartial = false,
    String? sourcePathOverride,
    String? vaultRootOverride,
    SysdCaller? sysd,
  }) async {
    clearError();
    final cleanName = targetName.trim();
    if (!isValidVaultDirectoryName(cleanName)) {
      error = PyxisUiError(
        code: 'invalid-input',
        message: 'Choose a valid vault folder name.',
        hint:
            'Use a single folder name without slashes or hidden control characters.',
      );
      notifyListeners();
      return null;
    }
    if (!targetVolume.writable ||
        !isValidVaultDirectoryName(targetVolume.uuid)) {
      error = PyxisUiError(
        code: 'invalid-input',
        message: 'Pick a writable USB stick (FAT32 or exFAT).',
      );
      notifyListeners();
      return null;
    }
    final sameVolume =
        targetVolume.uuid == source.uuid || targetVolume.device == source.device;
    if (sameVolume && cleanName.toLowerCase() == source.directory.toLowerCase()) {
      error = PyxisUiError(
        code: 'invalid-input',
        message: 'Choose a new folder name different from the damaged vault.',
      );
      notifyListeners();
      return null;
    }
    if (sourcePassword.isEmpty) {
      error = PyxisUiError(
        code: 'invalid-input',
        message: 'Type the vault password.',
      );
      notifyListeners();
      return null;
    }
    final minChars = appInfo.minPasswordChars.toInt();
    if (destPassword.runes.length < minChars) {
      error = PyxisUiError(
        code: 'invalid-input',
        message: 'Use at least $minChars characters for the new vault password.',
      );
      notifyListeners();
      return null;
    }

    _setBusy(true);
    final callSysd = kReleaseMode ? sysdCall : (sysd ?? sysdCall);
    final sourcePath = kReleaseMode
        ? source.readOnlyPath
        : (sourcePathOverride ?? source.readOnlyPath);
    final vaultRoot = kReleaseMode
        ? kPyxisOsVaultsRoot
        : (vaultRootOverride ?? kPyxisOsVaultsRoot);
    final hadOpenSession = screen == AppScreen.vault || vaultInfo != null;
    final oldExposedUuid = osExposedUuid;
    var sessionUnlocked = oldExposedUuid != null;
    var sessionClosed = false;
    var sysdTouched = false;
    var backendUnlocked = false;
    var createdTarget = false;
    var recoveryCompleted = false;
    String? newExposedUuid;
    String? writablePath;

    try {
      // Step 1: verify sourcePassword against the read-only source BEFORE
      // closing the open degraded session or calling pyxis-sysd.
      // A wrong password reaches no sysd op and leaves the open vault intact.
      try {
        await backend.selectFolderPath(sourcePath);
        await backend.verifyPasswordReadonly(sourcePassword);
      } finally {
        backend.forgetVerified();
      }

      // Step 2: close the open degraded session if any (without sending
      // session_lock to sysd, so an existing read-only mount on another stick
      // stays intact and we control the exact release/mount/expose order).
      if (hadOpenSession) {
        sessionClosed = true;
        autoLock.setUnlocked(false);
        unawaited(secureClipboard.clearNow());
        await audio.stopOnLock();
        await mediaSession?.onVaultLocked();
        mediaCache.clearOnLock();
        await backend.lock();
        pendingKeyfileName = null;
        vaultInfo = null;
        entryList = null;
        error = null;
        sharedWaitingCount = 0;
        vaultReplaced = false;
        repairedPages = lostPages = 0;
        keptVersionPath = null;
        dropOverlayVisible = false;
        _thumbVersions.clear();
        notifyListeners();
      }

      // Step 3: release any active exposure before exposing the target so two
      // sticks are never read-write at once and the damaged source stick has
      // BLKROSET restored. A failed release is never swallowed: it aborts into
      // the failure path, where session_lock lets sysd handle a stuck exposure.
      var releasedSource = false;
      if (oldExposedUuid != null) {
        sysdTouched = true;
        await releaseVaultExposure(oldExposedUuid, call: callSysd);
        releasedSource = oldExposedUuid == source.uuid;
        osExposedUuid = null;
      }

      // For a second-stick target (Option B), releasing the source exposure
      // unmounted /run/pyxis/mounts/<source uuid>. Remount the source device
      // plain read-only before exposing the target.
      if (!sameVolume && releasedSource) {
        sysdTouched = true;
        final mountReply = await callSysd(
          {'op': 'device_mount', 'device': source.device},
          timeout: const Duration(seconds: 40),
        );
        final mountedUuid = mountReply['uuid'];
        if (mountedUuid is! String || mountedUuid.isEmpty) {
          throw const SysdError(
            'invalid_reply',
            'pyxisOS gave an invalid answer.',
          );
        }
        if (mountedUuid != source.uuid) {
          throw PyxisUiError(
            code: 'vault-changed',
            message: 'The source stick changed; nothing was recovered.',
          );
        }
        final mountedPoint = mountReply['mount_point'];
        final expectedSourceMount = '$kPyxisOsMountsRoot/${source.uuid}';
        if (mountedPoint is! String || mountedPoint != expectedSourceMount) {
          throw const SysdError(
            'invalid_reply',
            'pyxisOS gave an invalid answer.',
          );
        }
      }

      // Step 4: ensure the sysd session is unlocked before vault_expose.
      if (!sessionUnlocked) {
        sysdTouched = true;
        await callSysd({'op': 'session_unlock'});
        sessionUnlocked = true;
      }

      // Step 5: expose the new empty destination folder on targetVolume.
      sysdTouched = true;
      final reply = await callSysd(
        {
          'op': 'vault_expose',
          'device': targetVolume.device,
          'uuid': targetVolume.uuid,
          'directory': cleanName,
          'create': true,
        },
        timeout: const Duration(seconds: 60),
      );
      final exposedReplyUuid = reply['uuid'];
      if (exposedReplyUuid is! String || exposedReplyUuid.isEmpty) {
        throw const SysdError('invalid_reply', 'pyxisOS gave an invalid answer.');
      }
      // Record the UUID sysd actually exposed before validating it, so the
      // failure path releases the real exposure if the stick changed.
      newExposedUuid = exposedReplyUuid;
      if (exposedReplyUuid != targetVolume.uuid) {
        throw PyxisUiError(
          code: 'vault-changed',
          message: 'The target stick changed; nothing was recovered.',
        );
      }
      final expectedMountPoint = '$vaultRoot/${targetVolume.uuid}';
      final mountPoint = reply['mount_point'];
      if (mountPoint is! String || mountPoint != expectedMountPoint) {
        throw const SysdError('invalid_reply', 'pyxisOS gave an invalid answer.');
      }
      writablePath = mountPoint;
      createdTarget = true;
      osExposedUuid = targetVolume.uuid;
      osVault = PyxisOsVault(
        device: targetVolume.device,
        uuid: targetVolume.uuid,
        directory: cleanName,
        filesystem: targetVolume.filesystem,
      );
      osPhrase = null;

      // Step 6: recover authenticated entries from the read-only source into
      // the newly exposed empty directory.
      progress = const ProgressState(
        label: 'Recovering vault…',
        done: 0,
        total: 0,
        cancellable: true,
      );
      notifyListeners();
      final report = await backend.recoverContainerIntoDir(
        source: sourcePath,
        dest: mountPoint,
        sourcePassword: sourcePassword,
        destPassword: destPassword,
        includePartial: includePartial,
      );
      recoveryCompleted = true;

      // Step 7: open the recovered vault the way F9 opens a vault after expose.
      pendingFolder = await backend.selectFolderPath(mountPoint);
      await backend.verifyPasswordReadonly(destPassword);
      await backend.unlockVerified(mountPoint);
      backendUnlocked = true;
      await _enterUnlockedVault();
      statusBanner = sameVolume
          ? 'Vault recovered into a new folder. Save a phrase for this PC in Settings if you use one.'
          : 'Vault recovered onto the other USB stick. Save a phrase for this PC in Settings if you use one.';
      notifyListeners();
      return report;
    } catch (e) {
      backend.forgetVerified();
      if (!sessionClosed && !sysdTouched) {
        // Failed during password pre-check before touching the open session
        // or calling sysd: leave the user in the open vault with a plain error.
        error = _recoverErrorToUi(e);
        notifyListeners();
        return null;
      }
      if (backendUnlocked) {
        try {
          await backend.lock();
        } catch (_) {}
      }
      // Remove files written by this recovery BEFORE releasing the exposure,
      // only once recoverContainerIntoDir itself completed (e.g. when opening
      // the recovered vault failed). salvage_into_empty_dir already removes
      // its own temp files and .pyxis.lock when it fails.
      if (createdTarget && recoveryCompleted && writablePath != null) {
        await cleanupImportedVaultContents(writablePath);
      }
      autoLock.setUnlocked(false);
      osExposedUuid = null;
      osVault = null;
      osPhrase = null;
      osVolumes = const [];
      pendingFolder = null;
      pendingKeyfileName = null;
      vaultInfo = null;
      entryList = null;
      sharedWaitingCount = 0;
      vaultReplaced = false;
      repairedPages = lostPages = 0;
      keptVersionPath = null;
      dropOverlayVisible = false;
      _thumbVersions.clear();
      if (newExposedUuid != null) {
        try {
          await releaseVaultExposure(newExposedUuid, call: callSysd);
        } catch (_) {}
      }
      if (sysdTouched || oldExposedUuid != null) {
        try {
          await callSysd(
            {'op': 'session_lock'},
            timeout: const Duration(seconds: 30),
          );
        } catch (_) {}
      }
      if (hadOpenSession || backendUnlocked || sessionClosed) {
        screen = AppScreen.start;
      }
      error = _recoverErrorToUi(e);
      notifyListeners();
      return null;
    } finally {
      clearProgress();
      _setBusy(false);
    }
  }

  PyxisUiError _recoverErrorToUi(Object raw) {
    if (raw is PyxisUiError || raw is FfiError) {
      return PyxisUiError.from(raw);
    }
    if (raw is SysdError) {
      return PyxisUiError(message: raw.message);
    }
    return PyxisUiError(
      message: 'pyxisOS could not recover the vault. Try again.',
    );
  }

  /// LAW-05.3 step 1, then the system steps in sysd (which ends this
  /// process). Bound to the panic hotkey.
  Future<void> panic() async {
    if (!kPyxisOs) return;
    try {
      await lockVault(keepUnsaved: false);
    } finally {
      await panicLock();
    }
  }

  void backToStart() {
    clearError();
    if (kPyxisOs) {
      backend.forgetVerified();
      osVault = null;
      osPhrase = null;
      if (osExposedUuid != null) {
        osExposedUuid = null;
        unawaited(lockSession());
      }
    }
    pendingFolder = null;
    pendingKeyfileName = null;
    quickStatus = null;
    unawaited(backend.clearPendingKeyfile().catchError((_) {}));
    screen = AppScreen.start;
    notifyListeners();
  }

  // ---- Keyfile 2FA & Recovery Key (Phase 3) ------------------------------

  Future<String?> pickKeyfile() => _chooseKeyfile(backend.pickKeyfile);

  /// Takes a file of a USB drive as the keyfile (Android TV).
  Future<String?> useKeyfile(String path) => _chooseKeyfile(() async {
    // The one of the vault before must not be cleared after this.
    await _keyfileCleared;
    return backend.useKeyfile(path);
  });

  Future<String?> _chooseKeyfile(Future<String?> Function() choose) async {
    clearError();
    try {
      final name = await choose();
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
      clearProgress();
      _setBusy(false);
    }
  }

  // ---- KDF benchmark, create, unlock, quick-unlock, lock -----------------

  Future<void> runKdfBenchmark() async {
    if (kdfEstimatesMs != null) return;
    try {
      final estimates = await backend.kdfBenchmark();
      kdfEstimatesMs = {for (final e in estimates) e.id: e.millis.toInt()};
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

  /// With [synced] it is made for a synced folder. With [hideUsed] it is then
  /// padded, and with [large] it can have 4 TiB instead of 1.
  Future<bool> createVault({
    required String password,
    String? algorithm,
    String? strength,
    int? pageSize,
    int? pageCount,
    bool synced = false,
    bool hideUsed = true,
    bool large = false,
  }) async {
    clearError();
    _setBusy(true);
    try {
      if (synced) {
        await backend.createSyncedVault(
          password: password,
          algorithm: algorithm,
          strength: strength,
          hideUsed: hideUsed,
          large: large,
        );
      } else {
        await backend.createVault(
          password: password,
          algorithm: algorithm,
          strength: strength,
          pageSize: pageSize,
          pageCount: pageCount,
        );
      }
      await _enterUnlockedVault();
      return true;
    } catch (e) {
      error = PyxisUiError.from(e);
      return false;
    } finally {
      clearProgress();
      _setBusy(false);
    }
  }

  Future<bool> unlockWithPassword(String password) async {
    clearError();
    _setBusy(true);
    try {
      final vault = osVault;
      if (kPyxisOs && vault != null) {
        await _unlockOnPyxisOs(vault, password);
      } else {
        await backend.unlock(password);
      }
      await _enterUnlockedVault();
      return true;
    } catch (e) {
      _setErrorUnlessCancelled(e);
      return false;
    } finally {
      clearProgress();
      _setBusy(false);
    }
  }

  /// Opens the pending local vault (e.g. USB drive on Android TV) strictly
  /// read-only without creating `.pyxis.lock`.
  Future<bool> unlockReadonlyWithPassword(String password) async {
    clearError();
    _setBusy(true);
    try {
      await backend.unlockReadonly(password);
      await _enterUnlockedVault();
      return true;
    } catch (e) {
      _setErrorUnlessCancelled(e);
      return false;
    } finally {
      clearProgress();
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
      clearProgress();
      _setBusy(false);
    }
  }

  Future<void> _enterUnlockedVault() async {
    pendingKeyfileName = null;
    vaultReplaced = false;
    repairedPages = lostPages = 0;
    keptVersionPath = null;
    settings = backend.getSettings();
    _syncThemeFromSettings();
    autoLock.configure(
      autoLockMinutes: settings.autoLockMinutes,
      playbackKeepsUnlocked: settings.playbackKeepsUnlocked,
    );
    final locks = _locks;
    final info = await backend.vaultInfo();
    final entries = await backend.listEntries();
    final waiting = await backend.sharedWaiting();
    // Locked again already, for example because the app was left.
    if (locks != _locks) return;
    vaultInfo = info;
    entryList = entries;
    sharedWaitingCount = waiting;
    mediaCache.maxThumbLoads = vaultInfo!.remote ? _remoteThumbLoads : null;
    screen = AppScreen.vault;
    autoLock.setUnlocked(true);
    if (platformInfo.quickUnlock) {
      unawaited(refreshQuickStatus());
    }
    notifyListeners();
  }

  Future<void> refreshVault({bool enqueueNewVideoThumbs = false}) async {
    if (screen != AppScreen.vault) return;
    final locks = _locks;
    final previousIds = enqueueNewVideoThumbs
        ? {for (final e in entryList?.entries ?? const <FfiEntryInfo>[]) e.id}
        : null;
    try {
      final info = await backend.vaultInfo();
      final entries = await backend.listEntries();
      // The names of a locked vault must not come back.
      if (locks != _locks) return;
      vaultInfo = info;
      entryList = entries;
      if (previousIds != null) {
        enqueueVideoThumbsForNewEntries(previousIds);
      }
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

  /// [keepUnsaved] is false when not even a moment may be lost.
  Future<void> lockVault({
    String? reason,
    bool requirePassword = false,
    bool keepUnsaved = true,
  }) async {
    autoLock.setUnlocked(false);
    if (keepUnsaved) await _keepUnsavedWork();
    backend.interruptRemote();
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
    _locks++;
    autoLock.setUnlocked(false);
    if (kPyxisOs) {
      // LAW-03.4: every lock path ends the write exposure.
      osVault = null;
      osPhrase = null;
      osExposedUuid = null;
      osVolumes = const [];
      await lockSession();
    }
    unawaited(secureClipboard.clearNow());
    await audio.stopOnLock();
    await mediaSession?.onVaultLocked();
    mediaCache.clearOnLock();
    pendingKeyfileName = null;
    vaultInfo = null;
    entryList = null;
    error = null;
    _hideProgress();
    sharedWaitingCount = 0;
    vaultReplaced = false;
    repairedPages = lostPages = 0;
    keptVersionPath = null;
    dropOverlayVisible = false;
    _thumbVersions.clear();
    settings = backend.getSettings();
    _syncThemeFromSettings();
    screen = AppScreen.start;
    final notice = [?reason, ?_unsavedNotice].join(' ');
    _unsavedNotice = null;
    if (notice.isNotEmpty) {
      statusBanner = notice;
    }
    unawaited(refreshVaults());
    notifyListeners();
  }

  Future<void> saveSettings(FfiSettingsInput input) async {
    clearError();
    try {
      settings = await backend.saveSettings(input);
      _syncThemeFromSettings();
      // It is emptied when nothing is to be remembered.
      unawaited(refreshVaults());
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

  Future<void> onAppPaused() => _pausing = _pause();

  Future<void> _pause() async {
    if (platformInfo.alwaysLockInBackground) await _keepUnsavedWork();
    backend.interruptRemote();
    await backend.onAppPaused();
    // The list may be locked now. It must not be there still when the user
    // comes back.
    await refreshVaults();
  }

  Future<void> onAppResumed() async {
    // Whoever called [onAppPaused] gets its errors.
    await _pausing?.then((_) {}, onError: (_) {});
    final waiting = await backend.onAppResumed();
    if (waiting != sharedWaitingCount) {
      sharedWaitingCount = waiting;
      notifyListeners();
    }
    // A stick may have been plugged in, or a folder renamed. With a vault open,
    // nobody sees the list, and a look at each vault on it can be slow.
    if (screen != AppScreen.vault) await refreshVaults();
  }

  @override
  void dispose() {
    // Queued appearance saves check this instead of notifying a dead
    // notifier if they finish after dispose (teardown, app shutdown).
    _disposed = true;
    audio.removeListener(_onAudioChanged);
    unawaited(_desktopDrops.close());
    unawaited(_eventSub?.cancel());
    unawaited(secureClipboard.clearNow());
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
