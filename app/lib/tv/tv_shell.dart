import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_tree.dart';
import 'package:pyxis/tv/tv_audio_player_screen.dart';
import 'package:pyxis/tv/tv_browser_screen.dart';
import 'package:pyxis/tv/tv_models.dart';
import 'package:pyxis/tv/tv_photo_viewer_screen.dart';
import 'package:pyxis/tv/tv_settings_screen.dart';
import 'package:pyxis/tv/tv_sources_screen.dart';
import 'package:pyxis/tv/tv_theme.dart';
import 'package:pyxis/tv/tv_unlock_screen.dart';
import 'package:pyxis/tv/tv_video_player_screen.dart';

/// Top-level Android TV shell coordinating [PyxisAppController],
/// [BrowserController], and [TvSourcesController] across Sources -> Unlock ->
/// Read-Only Browser -> Video / Photo / Audio / Settings.
///
/// Automatically pops every pushed media viewer and resets transient browser
/// state whenever the vault locks.
class TvPyxisShell extends StatefulWidget {
  const TvPyxisShell({
    super.key,
    required this.app,
    this.browser,
    this.sources,
  });

  final PyxisAppController app;
  final BrowserController? browser;
  final TvSourcesController? sources;

  @override
  State<TvPyxisShell> createState() => _TvPyxisShellState();
}

class _TvPyxisShellState extends State<TvPyxisShell> {
  late final BrowserController _browser;
  late final TvSourcesController _sources;
  late final bool _ownsBrowser;
  late final bool _ownsSources;
  AppScreen _lastScreen = AppScreen.start;
  final TvBackKeyGuard _backKey = TvBackKeyGuard();

  /// The keyfile that was chosen for the vault on the unlock screen.
  String? _keyfilePath;

  @override
  void initState() {
    super.initState();
    _backKey.attach();
    _ownsBrowser = widget.browser == null;
    _ownsSources = widget.sources == null;
    _browser = widget.browser ?? BrowserController(widget.app);
    _sources = widget.sources ?? TvSourcesController();
    _lastScreen = widget.app.screen;
    widget.app.addListener(_onAppChanged);
  }

  @override
  void dispose() {
    _backKey.detach();
    widget.app.removeListener(_onAppChanged);
    if (_ownsBrowser) _browser.dispose();
    if (_ownsSources) _sources.dispose();
    super.dispose();
  }

  void _onAppChanged() {
    final current = widget.app.screen;
    if (_lastScreen == AppScreen.vault && current != AppScreen.vault) {
      _browser.resetOnLock();
      _sources.setActiveSource(null);
      if (mounted) {
        Navigator.of(context).popUntil((route) => route.isFirst);
      }
    }
    _lastScreen = current;
  }

  Future<void> _selectRemote(TvRemoteProfile profile) async {
    if (widget.app.busy) return;
    _keyfilePath = null;
    _sources.setActiveSource(TvVaultSource.remote(profile));
    if (profile.credentialMode == TvCredentialMode.savedKeystore &&
        _sources.onOpenRemoteVault != null) {
      final info = await _sources.onOpenRemoteVault!(profile);
      if (info != null) {
        await widget.app.openResolvedFolder(info);
        return;
      }
      return;
    }
    if (profile.credentialMode == TvCredentialMode.askEveryTime &&
        _sources.onOpenRemoteVault != null) {
      // Transition straight to TvUnlockScreen where the user enters both the
      // server credential and the vault passphrase before connecting.
      await widget.app.openResolvedFolder(
        FfiFolderInfo(
          path: profile.label,
          kind: 'vault',
          requiresKeyfile: false,
          hasRecoveryKey: false,
          remote: true,
        ),
      );
      return;
    }
    await widget.app.openKnownVault('remote://${profile.id}');
  }

  Future<void> _selectUsb(TvUsbVault vault) async {
    if (widget.app.busy) return;
    _keyfilePath = null;
    _sources.setActiveSource(TvVaultSource.usb(vault));
    if (_sources.onOpenUsbVault != null) {
      final info = await _sources.onOpenUsbVault!(vault);
      if (info != null) await widget.app.openResolvedFolder(info);
      return;
    }
    await widget.app.openKnownVault(vault.vaultPath);
  }

  Future<bool> _handleUnlock({
    required String passphrase,
    String? serverSecret,
  }) async {
    final active = _sources.activeSource;
    final remote = active?.remote;
    if (remote != null &&
        remote.credentialMode == TvCredentialMode.askEveryTime &&
        _sources.onOpenRemoteVault != null) {
      final info = await _sources.onOpenRemoteVault!(
        remote,
        serverSecret: serverSecret,
      );
      if (info == null) return false;
      await widget.app.openResolvedFolder(info);
      // Only now did the server say whether the vault needs a keyfile, and
      // opening it has cleared the one that was chosen after the last try.
      final keyfile = _keyfilePath;
      if (keyfile != null && await widget.app.useKeyfile(keyfile) == null) {
        return false;
      }
    }
    final ok = active?.isUsb == true
        ? await widget.app.unlockReadonlyWithPassword(passphrase)
        : await widget.app.unlockWithPassword(passphrase);
    if (ok && remote != null) {
      final details = await widget.app.backend.remoteDetails();
      if (details != null) {
        _sources.setCachedCiphertextBytes(details.cachedBytes.toInt());
      }
    }
    return ok;
  }

  Future<String?> _pickKeyfile() async {
    final List<TvUsbKeyfile> files;
    try {
      files = await _sources.listUsbKeyfiles();
    } catch (e) {
      widget.app.setError(e);
      return null;
    }
    if (!mounted) return null;
    if (files.isEmpty) {
      widget.app.setError(
        const FfiError(
          code: 'not-found',
          message: 'No files found on attached USB drives.',
          hint: 'Plug in the drive with the keyfile, then try again.',
          detail: '',
        ),
      );
      return null;
    }
    final chosen = await showDialog<TvUsbKeyfile>(
      context: context,
      builder: (_) => TvUsbFilePickerDialog(
        title: 'Select Keyfile from USB',
        subtitle: 'The vault opens only with its password and this file.',
        files: files,
      ),
    );
    if (!mounted || chosen == null) return null;
    _keyfilePath = chosen.filePath;
    return widget.app.useKeyfile(chosen.filePath);
  }

  void _backToSources() {
    _sources.setActiveSource(null);
    widget.app.backToStart();
  }

  Future<void> _lockVault() async {
    _browser.resetOnLock();
    _sources.setActiveSource(null);
    if (mounted) {
      Navigator.of(context).popUntil((route) => route.isFirst);
    }
    await widget.app.lockVault();
  }

  void _openSettings() {
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (routeContext) => TvSettingsScreen(
          app: widget.app,
          sources: _sources,
          onBack: () => Navigator.of(routeContext).pop(),
        ),
      ),
    );
  }

  void _openVideo(FfiEntryInfo entry) {
    final videos = _browser.visibleItems
        .where((i) => !i.isFolder && i.entry?.kind == 'video')
        .map((i) => i.entry!)
        .toList();
    final playlist = videos.isNotEmpty ? videos : [entry];
    final idx = playlist.indexWhere((e) => e.id == entry.id);
    unawaited(widget.app.audio.pause());
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => TvVideoPlayerScreen(
          app: widget.app,
          playlist: playlist,
          initialIndex: idx < 0 ? 0 : idx,
        ),
      ),
    );
  }

  void _openPhoto(FfiEntryInfo entry) {
    final scoped = imagesInScope(
      _browser.entryList,
      folder: _browser.currentFolder,
    );
    final images = scoped.any((e) => e.id == entry.id) ? scoped : [entry];
    final idx = images.indexWhere((e) => e.id == entry.id);
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => TvPhotoViewerScreen(
          app: widget.app,
          images: images,
          initialIndex: idx < 0 ? 0 : idx,
        ),
      ),
    );
  }

  Future<void> _openAudio(FfiEntryInfo entry) async {
    final tracks = _browser.visibleItems
        .where((i) => !i.isFolder && i.entry?.kind == 'audio')
        .map((i) => i.entry!)
        .toList();
    final queue = tracks.isNotEmpty ? tracks : [entry];
    final idx = queue.indexWhere((e) => e.id == entry.id);
    await widget.app.audio.playQueue(queue, startIndex: idx < 0 ? 0 : idx);
    if (!mounted) return;
    await Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => TvAudioPlayerScreen(app: widget.app),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: Listenable.merge([widget.app, _sources]),
      builder: (context, _) {
        switch (widget.app.screen) {
          case AppScreen.start:
          case AppScreen.create:
            return TvSourcesScreen(
              sources: _sources,
              statusBanner: widget.app.statusBanner,
              opening: widget.app.busy
                  ? _sources.activeSource?.displayName
                  : null,
              onCancelOpening: widget.app.cancelOperation,
              error: tvError(widget.app.error),
              onSelectRemote: (profile) => unawaited(_selectRemote(profile)),
              onSelectUsb: (vault) => unawaited(_selectUsb(vault)),
              onOpenSettings: _openSettings,
            );
          case AppScreen.unlock:
            final source =
                _sources.activeSource ??
                TvVaultSource.usb(
                  TvUsbVault(
                    volumeLabel: 'Storage',
                    vaultName: widget.app.pendingFolder?.path ?? 'Vault',
                    vaultPath: widget.app.pendingFolder?.path ?? '',
                    isPackLayout: false,
                  ),
                );
            return TvUnlockScreen(
              app: widget.app,
              source: source,
              onBack: _backToSources,
              onUnlock: _handleUnlock,
              onPickKeyfile: _pickKeyfile,
            );
          case AppScreen.vault:
            final active = _sources.activeSource;
            return TvBrowserScreen(
              app: widget.app,
              browser: _browser,
              source: active,
              onOpenVideo: _openVideo,
              onOpenPhoto: _openPhoto,
              onOpenAudio: (entry) => unawaited(_openAudio(entry)),
              onOpenSettings: _openSettings,
              onLock: () => unawaited(_lockVault()),
              onRefreshRemote: active?.remote != null
                  ? () => _sources.refreshRemoteVault(active!.remote!)
                  : null,
            );
        }
      },
    );
  }
}
