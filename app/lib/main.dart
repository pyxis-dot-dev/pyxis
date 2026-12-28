import 'dart:async';
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:media_kit/media_kit.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/backend.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/auth_screens.dart';
import 'package:pyxis/features/auth/pyxis_os_screens.dart';
import 'package:pyxis/features/browser/archive_dialogs.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/features/container/container_screen.dart';
import 'package:pyxis/features/container/merge_screen.dart';
import 'package:pyxis/features/diagnostics/diagnostics_screen.dart';
import 'package:pyxis/features/disc/disc_browser.dart';
import 'package:pyxis/features/player/video_player_screen.dart';
import 'package:pyxis/features/settings/appearance_screen.dart';
import 'package:pyxis/features/settings/settings_screen.dart';
import 'package:pyxis/features/viewer/gallery_view.dart';
import 'package:pyxis/features/viewer/pdf_viewer.dart';
import 'package:pyxis/features/viewer/photo_viewer.dart';
import 'package:pyxis/features/viewer/text_editor_screen.dart';
import 'package:pyxis/media/libmpv_library.dart';
import 'package:pyxis/platform/android_channel.dart';
import 'package:pyxis/platform/desktop_drop_channel.dart';
import 'package:pyxis/platform/pyxis_loader.dart';
import 'package:pyxis/platform/pyxis_os.dart';
import 'package:pyxis/platform/pyxis_tv.dart';
import 'package:pyxis/tv/tv_models.dart';
import 'package:pyxis/tv/tv_shell.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  // One libmpv for media_kit and the video plugin (see LibmpvLibrary).
  MediaKit.ensureInitialized(libmpv: LibmpvLibrary.path);
  await initPyxisBridge();
  final androidDir = Platform.isAndroid
      ? await PyxisAndroidChannel.getAppFilesDir()
      : null;
  final handle = createApp(configDir: androidDir, dataDir: androidDir);
  runApp(PyxisApp(backend: FfiPyxisBackend(handle)));
}

/// Decides whether an [AppLifecycleState] transition represents entering the
/// background (and should notify Rust's background-lock handler).
///
/// Critical for Android system pickers (`ACTION_OPEN_DOCUMENT` / SAF): Flutter
/// emits `paused -> hidden -> inactive -> resumed` when returning from another
/// Activity. Triggering background lock on `hidden` would fire *after* the
/// picker returned and Rust dropped its `PickerTicket`, immediately locking
/// the vault mid-import.
bool shouldTriggerBackgroundLock({
  required AppLifecycleState previous,
  required AppLifecycleState next,
  required bool isAndroid,
}) {
  if (next == AppLifecycleState.detached) return true;
  if (isAndroid) {
    return next == AppLifecycleState.paused &&
        previous != AppLifecycleState.paused;
  }
  if (next == AppLifecycleState.hidden) {
    return previous == AppLifecycleState.resumed ||
        previous == AppLifecycleState.inactive;
  }
  if (next == AppLifecycleState.paused) {
    return previous != AppLifecycleState.hidden &&
        previous != AppLifecycleState.paused;
  }
  return false;
}

class PyxisApp extends StatefulWidget {
  const PyxisApp({super.key, required this.backend, this.nowMs});

  final PyxisBackend backend;
  final int Function()? nowMs;

  @override
  State<PyxisApp> createState() => _PyxisAppState();
}

class _PyxisAppState extends State<PyxisApp> with WidgetsBindingObserver {
  final GlobalKey<NavigatorState> _navKey = GlobalKey<NavigatorState>();
  late final PyxisAppController _app;
  late final BrowserController _browser;
  TvSourcesController? _tvSources;
  AppScreen _lastScreen = AppScreen.start;
  bool _listWasUnlocked = false;
  AppLifecycleState _lifecycleState = AppLifecycleState.resumed;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _app = PyxisAppController(widget.backend, nowMs: widget.nowMs);
    _browser = BrowserController(_app);
    if (isPyxisTvActive) {
      _tvSources = TvSourcesController(
        onTestConnection: (profile, secret) async {
          final res = await widget.backend.directRemoteTest(
            profile: profile.toFfi(),
            credential: secret,
          );
          final ch = res.hostKeyChallenge;
          if (ch != null) {
            return TvConnectionTestResult.challenge(
              TvHostKeyChallenge(
                host: ch.host,
                port: ch.port,
                keyType: ch.keyType,
                fingerprintSha256: ch.fingerprintSha256,
                isMismatch: ch.isMismatch,
              ),
              message: res.message,
            );
          }
          return res.ok
              ? TvConnectionTestResult.success(res.message)
              : TvConnectionTestResult.failure(res.message);
        },
        onCancelTest: _app.cancelOperation,
        onSaveProfile: (profile, secret) async {
          await widget.backend.directRemoteSave(
            profile: profile.toFfi(),
            credential: secret,
          );
        },
        onDeleteProfile: (profileId) =>
            widget.backend.directRemoteDelete(profileId),
        onUpdateCredentialMode: (profile, nextMode, {secret}) async {
          await widget.backend.directRemoteSetCredentialMode(
            profileId: profile.id,
            mode: nextMode.id,
            credential: secret,
          );
        },
        onSetPinned: (profileId, pinned) async {
          await widget.backend.directRemoteSetPinned(
            profileId: profileId,
            pinned: pinned,
          );
        },
        onSetCacheLimit: (limit) async {
          widget.backend.setRemoteCacheLimit(limit.bytes);
        },
        onClearCache: () => widget.backend.clearRemoteCache(),
        onRefreshRemoteVault: (_) async {
          await _app.refreshRemote();
          final details = await widget.backend.remoteDetails();
          if (details != null) {
            _tvSources?.setCachedCiphertextBytes(details.cachedBytes.toInt());
          }
        },
        onOpenRemoteVault: (profile, {serverSecret}) async {
          final ok = await _app.selectDirectRemoteVault(
            profile.id,
            serverCredential: serverSecret,
          );
          return ok ? _app.pendingFolder : null;
        },
        onOpenUsbVault: (vault) async =>
            await _app.selectUsbVault(vault.vaultPath)
            ? _app.pendingFolder
            : null,
        onAskForUsbAccess: PyxisAndroidChannel.askForUsbAccess,
        onRefreshUsb: () async {
          final found = await PyxisAndroidChannel.listUsbVaults();
          return [
            for (final v in found)
              TvUsbVault(
                volumeLabel: v.volumeLabel,
                vaultName: v.vaultName,
                vaultPath: v.vaultPath,
                isPackLayout: v.isPackLayout,
              ),
          ];
        },
        onGenerateSshKey: (profileId) =>
            widget.backend.directRemoteGenerateSshKey(profileId),
        onStageSshKeyFile: (profileId, filePath, {passphrase}) =>
            widget.backend.directRemoteStageSshKeyFile(
              profileId: profileId,
              path: filePath,
              passphrase: passphrase,
            ),
        onDiscardStagedCredential: (profileId) =>
            widget.backend.directRemoteDiscardStagedCredential(profileId),
        onListUsbKeyfiles: () async {
          final found = await PyxisAndroidChannel.listUsbKeyfiles();
          return [
            for (final k in found)
              TvUsbKeyfile(
                volumeLabel: k.volumeLabel,
                fileName: k.fileName,
                filePath: k.filePath,
                sizeBytes: k.sizeBytes,
              ),
          ];
        },
      );
      unawaited(
        widget.backend.directRemoteList().then((profiles) {
          _tvSources?.replaceRemoteProfiles([
            for (final p in profiles) TvRemoteProfile.fromFfi(p),
          ]);
        }).catchError((Object _) {}),
      );
      if (Platform.isAndroid) {
        unawaited(_tvSources!.refreshUsb());
      }
    }
    _app.addListener(_onScreenChanged);
    HardwareKeyboard.instance.addHandler(_onGlobalKeyEvent);
    if (_app.platformInfo.dropImport && !isPyxisOs && !isPyxisTvActive) {
      DesktopDropChannel.register(
        onHover: _app.onDesktopDropHover,
        onDrop: _app.onDesktopDrop,
        onLeave: _app.onDesktopDropLeave,
      );
    }
    PyxisAndroidChannel.setOnShareReceived(() {
      unawaited(_app.onAppResumed());
    });
    PyxisAndroidChannel.setOnUsbEjected((_) {
      if (_app.screen == AppScreen.vault) {
        unawaited(_app.lockVault(reason: 'USB drive removed.'));
      }
      final tvSources = _tvSources;
      if (tvSources != null) {
        unawaited(tvSources.refreshUsb());
      }
    });
    _app.autoLock.onHoldChanged = (holding) =>
        unawaited(PyxisAndroidChannel.keepScreenOn(holding));
  }

  void _recordGlobalActivity() {
    _app.autoLock.recordActivity();
  }

  bool _onGlobalKeyEvent(KeyEvent event) {
    if (event is KeyDownEvent) {
      _app.autoLock.recordActivity();
    }
    return false;
  }

  void _onScreenChanged() {
    if (_lastScreen == AppScreen.vault && _app.screen != AppScreen.vault) {
      _browser.resetOnLock();
      // Dismiss any pushed routes or dialogs (viewers, Settings, Archive
      // dialogs, Container tools) so unlocked vault data never stays visible
      // over StartScreen / UnlockScreen after auto-lock or background lock.
      _navKey.currentState?.popUntil((route) => route.isFirst);
    } else if (_listWasUnlocked &&
        _app.listIsLocked &&
        _app.screen == AppScreen.start) {
      // So does what is about a vault of the list.
      _navKey.currentState?.popUntil((route) => route.isFirst);
    }
    _lastScreen = _app.screen;
    _listWasUnlocked = _app.listIsUnlocked;
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final prev = _lifecycleState;
    _lifecycleState = state;
    final isAndroid = _app.platformInfo.platform == 'android';
    if (shouldTriggerBackgroundLock(
      previous: prev,
      next: state,
      isAndroid: isAndroid,
    )) {
      unawaited(_app.onAppPaused());
    } else if (state == AppLifecycleState.resumed) {
      unawaited(_app.onAppResumed());
      _tvSources?.onResumed();
    }
  }

  @override
  void dispose() {
    HardwareKeyboard.instance.removeHandler(_onGlobalKeyEvent);
    if (_app.platformInfo.dropImport && !isPyxisOs && !isPyxisTvActive) {
      DesktopDropChannel.unregister();
    }
    PyxisAndroidChannel.setOnUsbEjected(null);
    WidgetsBinding.instance.removeObserver(this);
    _app.removeListener(_onScreenChanged);
    _tvSources?.dispose();
    _browser.dispose();
    _app.dispose();
    unawaited(widget.backend.shutdown());
    super.dispose();
  }

  void _push(BuildContext context, Widget page) {
    unawaited(
      Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => page)),
    );
  }

  bool _imageViewerOpen = false;
  bool _videoPlayerOpen = false;
  bool _archiveDialogOpen = false;
  bool _pdfViewerOpen = false;
  bool _discBrowserOpen = false;
  bool _textEditorOpen = false;

  void _openArchiveDialog(BuildContext context, FfiEntryInfo entry) {
    if (_archiveDialogOpen) return;
    _archiveDialogOpen = true;
    unawaited(
      showExtractDialog(
        context,
        _browser,
        entry,
      ).whenComplete(() => _archiveDialogOpen = false),
    );
  }

  void _openDiscBrowser(BuildContext context, FfiEntryInfo entry) {
    if (_discBrowserOpen) return;
    _discBrowserOpen = true;
    unawaited(
      Navigator.of(context)
          .push<void>(
            MaterialPageRoute<void>(
              builder: (_) => DiscBrowserScreen(
                app: _app,
                browser: _browser,
                entry: entry,
              ),
            ),
          )
          .whenComplete(() => _discBrowserOpen = false),
    );
  }

  void _openPdfViewer(BuildContext context, FfiEntryInfo entry) {
    if (_pdfViewerOpen) return;
    _pdfViewerOpen = true;
    unawaited(
      Navigator.of(context)
          .push<void>(
            MaterialPageRoute<void>(
              builder: (_) => PdfViewerScreen(
                app: _app,
                entry: entry,
                onExportEntry: !isPyxisOs && _app.platformInfo.export_
                    ? (e) async {
                        final dest = await _app.backend.exportEntry(e.id);
                        if (dest != null) {
                          _browser.setToast('Exported to $dest.');
                        }
                      }
                    : null,
              ),
            ),
          )
          .whenComplete(() => _pdfViewerOpen = false),
    );
  }

  void _openTextEditor(
    BuildContext context,
    FfiEntryInfo entry, {
    String? initialContent,
    int? initialLine,
    String? initialSearchQuery,
  }) {
    if (_textEditorOpen) return;
    _textEditorOpen = true;
    unawaited(
      Navigator.of(context)
          .push<void>(
            MaterialPageRoute<void>(
              builder: (_) => TextEditorScreen(
                app: _app,
                entry: entry,
                initialContent: initialContent,
                initialLine: initialLine,
                initialSearchQuery: initialSearchQuery,
                onExportEntry: !isPyxisOs && _app.platformInfo.export_
                    ? (e) async {
                        final dest = await _app.backend.exportEntry(e.id);
                        if (dest != null) {
                          _browser.setToast('Exported to $dest.');
                        }
                      }
                    : null,
              ),
            ),
          )
          .whenComplete(() => _textEditorOpen = false),
    );
  }

  void _openAudioPlayer(FfiEntryInfo entry) {
    final scoped = _browser.visibleItems
        .where((item) => !item.isFolder && item.entry!.kind == 'audio')
        .map((item) => item.entry!)
        .toList();
    final tracks = scoped.isEmpty ? [entry] : scoped;
    final idx = tracks
        .indexWhere((e) => e.id == entry.id)
        .clamp(0, tracks.length - 1);
    unawaited(_app.audio.playQueue(tracks, startIndex: idx));
  }

  void _openImageViewer(
    BuildContext context, {
    FfiEntryInfo? entry,
    bool startSlideshow = false,
  }) {
    if (_imageViewerOpen) return;
    final scoped = _browser.visibleItems
        .where((item) => !item.isFolder && item.entry!.kind == 'image')
        .map((item) => item.entry!)
        .toList();
    final List<FfiEntryInfo> images;
    if (entry != null && !scoped.any((e) => e.id == entry.id)) {
      images = [entry];
    } else if (scoped.isEmpty) {
      images = entry != null ? [entry] : const <FfiEntryInfo>[];
    } else {
      images = scoped;
    }
    if (images.isEmpty) return;
    final idx = entry == null
        ? 0
        : images
              .indexWhere((e) => e.id == entry.id)
              .clamp(0, images.length - 1);
    _imageViewerOpen = true;
    unawaited(
      Navigator.of(context)
          .push<void>(
            PageRouteBuilder<void>(
              opaque: false,
              transitionDuration: const Duration(milliseconds: 180),
              reverseTransitionDuration: const Duration(milliseconds: 150),
              pageBuilder: (_, _, _) => PhotoViewerScreen(
                app: _app,
                images: images,
                initialIndex: idx,
                autoStartSlideshow: startSlideshow,
                onExportEntry: !isPyxisOs && _app.platformInfo.export_
                    ? (e) async {
                        final dest = await _app.backend.exportEntry(e.id);
                        if (dest != null) {
                          _browser.setToast('Exported to $dest.');
                        }
                      }
                    : null,
              ),
              transitionsBuilder: (_, anim, _, child) => FadeTransition(
                opacity: CurvedAnimation(parent: anim, curve: Curves.easeOut),
                child: child,
              ),
            ),
          )
          .whenComplete(() => _imageViewerOpen = false),
    );
  }

  void _openVideoPlayer(BuildContext context, FfiEntryInfo entry) {
    if (_videoPlayerOpen) return;
    if (_app.audio.isPlaying) {
      unawaited(_app.audio.pause());
    }
    final scoped = _browser.visibleItems
        .where((item) => !item.isFolder && item.entry!.kind == 'video')
        .map((item) => item.entry!)
        .toList();
    final videos = scoped.isEmpty ? [entry] : scoped;
    final idx = videos
        .indexWhere((e) => e.id == entry.id)
        .clamp(0, videos.length - 1);
    _videoPlayerOpen = true;
    unawaited(
      Navigator.of(context)
          .push<void>(
            MaterialPageRoute<void>(
              builder: (_) => VideoPlayerScreen(
                app: _app,
                entry: entry,
                videos: videos,
                initialIndex: idx,
                onExportEntry: !isPyxisOs && _app.platformInfo.export_
                    ? (e) async {
                        final dest = await _app.backend.exportEntry(e.id);
                        if (dest != null) {
                          _browser.setToast('Exported to $dest.');
                        }
                      }
                    : null,
              ),
            ),
          )
          .whenComplete(() => _videoPlayerOpen = false),
    );
  }

  void _openSettings(BuildContext context) {
    _push(
      context,
      SettingsScreen(
        app: _app,
        onOpenDiagnostics: () => _push(context, DiagnosticsScreen(app: _app)),
      ),
    );
  }

  void _openContainerTools(BuildContext context, {bool recoveryOnly = false}) {
    _push(context, ContainerScreen(app: _app, recoveryOnly: recoveryOnly));
  }

  void _openMerge(BuildContext context) {
    _push(context, MergeScreen(app: _app));
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: Listenable.merge([_app, _browser]),
      builder: (_, _) => MaterialApp(
        navigatorKey: _navKey,
        title: 'Pyxis',
        debugShowCheckedModeBanner: false,
        theme: buildPyxisTheme(
          brightness: Brightness.light,
          lightSurface: _app.lightSurface,
          accent: _app.accentPreset,
          customAccentHex: _app.customAccentHex,
          density: _app.uiDensity,
          reducedMotion: _app.reducedMotion,
        ),
        darkTheme: buildPyxisTheme(
          brightness: Brightness.dark,
          darkSurface: _app.darkSurface,
          accent: _app.accentPreset,
          customAccentHex: _app.customAccentHex,
          density: _app.uiDensity,
          reducedMotion: _app.reducedMotion,
        ),
        themeMode: _app.flutterThemeMode,
        themeAnimationDuration: _app.reducedMotion
            ? Duration.zero
            : const Duration(milliseconds: 200),
        themeAnimationCurve: Curves.easeOut,
        builder: (context, child) {
          final brightness = Theme.of(context).brightness;
          final systemScale = MediaQuery.textScalerOf(context).scale(1.0);
          // AnnotatedRegion instead of a SystemChrome call in build: the
          // framework applies the style when it changes, with no platform
          // channel traffic on every rebuild. Routes can still override it
          // (the media viewers annotate for light icons on black).
          return AnnotatedRegion<SystemUiOverlayStyle>(
            value: brightness == Brightness.dark
                ? SystemUiOverlayStyle.light
                : SystemUiOverlayStyle.dark,
            // Reduce motion really means it: no Hero flights on top of the
            // zero-duration page transitions and theme animation above.
            child: HeroMode(
              enabled: !_app.reducedMotion,
              child: MediaQuery(
                data: MediaQuery.of(context).copyWith(
                  textScaler: TextScaler.linear(
                    systemScale * _app.textScaleFactor,
                  ),
                  disableAnimations:
                      MediaQuery.disableAnimationsOf(context) ||
                      _app.reducedMotion,
                ),
                child: PanicHotkey(
                  controller: _app,
                  child: Listener(
                    behavior: HitTestBehavior.translucent,
                    onPointerDown: (_) => _recordGlobalActivity(),
                    onPointerMove: (_) => _recordGlobalActivity(),
                    onPointerSignal: (_) => _recordGlobalActivity(),
                    child: Stack(
                      children: [
                        child ?? const SizedBox.shrink(),
                        if (_app.screen == AppScreen.vault)
                          Positioned(
                            top: 0,
                            left: 0,
                            right: 0,
                            child: AutoLockWarningBanner(
                              autoLock: _app.autoLock,
                              asOverlay: true,
                            ),
                          ),
                      ],
                    ),
                  ),
                ),
              ),
            ),
          );
        },
        home: Builder(
          builder: (context) {
            if (isPyxisTvActive && _tvSources != null) {
              return TvPyxisShell(
                app: _app,
                browser: _browser,
                sources: _tvSources,
              );
            }
            return switch (_app.screen) {
              AppScreen.start => StartScreen(
                controller: _app,
                onOpenSettings: () => _openSettings(context),
              ),
              AppScreen.unlock => UnlockScreen(
                controller: _app,
                onOpenRecover: isPyxisOs
                    ? null
                    : () => _openContainerTools(context, recoveryOnly: true),
              ),
              AppScreen.create => CreateVaultScreen(controller: _app),
              AppScreen.vault => VaultShell(
                app: _app,
                browser: _browser,
                showAutoLockBanner: false,
                onOpenImage: (e) => _openImageViewer(context, entry: e),
                onOpenVideo: (e) => _openVideoPlayer(context, e),
                onOpenAudio: _openAudioPlayer,
                onOpenArchive: (e) => _openArchiveDialog(context, e),
                onOpenDisc: (e) => _openDiscBrowser(context, e),
                onOpenPdf: (e) => _openPdfViewer(context, e),
                onOpenText:
                    (e, {initialContent, initialLine, initialSearchQuery}) =>
                        _openTextEditor(
                          context,
                          e,
                          initialContent: initialContent,
                          initialLine: initialLine,
                          initialSearchQuery: initialSearchQuery,
                        ),
                onStartSlideshow: () =>
                    _openImageViewer(context, startSlideshow: true),
                onOpenSettings: () => _openSettings(context),
                onOpenAppearance: () =>
                    _push(context, AppearanceScreen(app: _app)),
                onOpenContainerTools: () => _openContainerTools(context),
                onOpenMerge: () => _openMerge(context),
                galleryBuilder: (ctx, items) => VaultGalleryView(
                  app: _app,
                  browser: _browser,
                  items: items,
                  onOpenImage: (e) => _openImageViewer(ctx, entry: e),
                  onOpenVideo: (e) => _openVideoPlayer(ctx, e),
                  onOpenAudio: _openAudioPlayer,
                  onOpenArchive: (e) => _openArchiveDialog(ctx, e),
                  onOpenDisc: (e) => _openDiscBrowser(ctx, e),
                  onOpenPdf: (e) => _openPdfViewer(ctx, e),
                  onOpenText: (e) => _openTextEditor(ctx, e),
                ),
              ),
            };
          },
        ),
      ),
    );
  }
}
