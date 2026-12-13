import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:media_kit_video/media_kit_video.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/media_theme.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/media/video_controller.dart';
import 'package:pyxis/platform/pyxis_os.dart';

/// Encrypted video player screen backed by `PyxisVideoController` (`media_kit`
/// + direct in-memory `mpv_stream_cb_add_ro` decryption), with smooth
/// `PageView` swiping between videos, native fullscreen toggle, auto-hiding
/// overlay HUD, and in-memory thumbnail capture.
class VideoPlayerScreen extends StatefulWidget {
  const VideoPlayerScreen({
    super.key,
    required this.app,
    required this.entry,
    this.videos,
    this.initialIndex,
    this.onExportEntry,
  });

  final PyxisAppController app;
  final FfiEntryInfo entry;
  final List<FfiEntryInfo>? videos;
  final int? initialIndex;
  final Future<void> Function(FfiEntryInfo entry)? onExportEntry;

  @override
  State<VideoPlayerScreen> createState() => _VideoPlayerScreenState();
}

class _VideoPlayerScreenState extends State<VideoPlayerScreen> {
  final FocusNode _focusNode = FocusNode();
  final GlobalKey _videoWidgetKey = GlobalKey();
  late final List<FfiEntryInfo> _videos;
  late final PageController _pageCtrl;
  late int _currentIndex;

  PyxisVideoController? _video;
  double _volume = 100.0;
  bool _isFullscreen = false;
  bool _hudVisible = true;
  bool _capturingThumb = false;
  bool _popped = false;
  int _openSeq = 0;
  Timer? _hudHideTimer;
  Timer? _statusTimer;
  String? _problemNote;
  String? _statusMessage;

  FfiEntryInfo get _currentEntry => _videos[_currentIndex];

  @override
  void initState() {
    super.initState();
    final provided = widget.videos;
    _videos = (provided != null && provided.isNotEmpty)
        ? provided
        : [widget.entry];
    final resolvedIdx =
        widget.initialIndex ??
        _videos.indexWhere((e) => e.id == widget.entry.id);
    _currentIndex = resolvedIdx.clamp(0, _videos.length - 1);
    _pageCtrl = PageController(initialPage: _currentIndex);

    widget.app.addListener(_onAppChanged);
    final video = widget.app.mediaSession?.video;
    _video = video;
    if (video != null) {
      video.addListener(_onVideoChanged);
      // Defer initial open until after the first frame so we never trigger
      // synchronous `setState()` during `initState()` or route mount.
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          unawaited(_openVideo(video, _currentEntry));
        }
      });
    }
    _scheduleHudAutoHide();
  }

  Future<void> _openVideo(
    PyxisVideoController video,
    FfiEntryInfo target,
  ) async {
    final seq = ++_openSeq;
    if (mounted) {
      setState(() => _problemNote = null);
    }
    try {
      await video.openEntry(target.id, fileName: target.name, autoPlay: true);
    } catch (e) {
      if (mounted && seq == _openSeq) {
        setState(() => _problemNote = PyxisUiError.from(e).toString());
      }
    }
    if (seq != _openSeq) return;
    try {
      final problem = await widget.app.backend.videoProblem(target.id);
      if (problem != null && mounted && seq == _openSeq) {
        setState(() => _problemNote = _describeProblem(problem));
      }
    } catch (_) {}
  }

  void _onPageChanged(int page) {
    if (page == _currentIndex || page < 0 || page >= _videos.length) return;
    widget.app.autoLock.recordActivity();
    setState(() {
      _currentIndex = page;
      _problemNote = null;
      _statusMessage = null;
    });
    _showHudTemporarily();
    final video = _video;
    if (video != null) {
      unawaited(_openVideo(video, _currentEntry));
    }
  }

  void _goToIndex(int target) {
    if (target < 0 || target >= _videos.length || target == _currentIndex) {
      return;
    }
    widget.app.autoLock.recordActivity();
    if (_pageCtrl.hasClients) {
      unawaited(
        _pageCtrl.animateToPage(
          target,
          duration: const Duration(milliseconds: 280),
          curve: Curves.easeOutCubic,
        ),
      );
    } else {
      _onPageChanged(target);
    }
  }

  String _describeProblem(String code) => switch (code) {
    'damaged' => 'This video failed its integrity check and cannot be played.',
    'unsupported' => 'This file type is not a supported video format.',
    'invalid-avi' => 'This .avi file has an invalid or unsupported header and cannot be played safely.',
    _ => 'Video playback reported an error ($code).',
  };

  void _onAppChanged() {
    if (widget.app.screen != AppScreen.vault && mounted && !_popped) {
      _popped = true;
      unawaited(_exitFullscreenIfNeeded());
      if (Navigator.of(context).canPop()) {
        Navigator.of(context).pop();
      }
    }
  }

  void _onVideoChanged() {
    final playing = _video?.isPlaying ?? false;
    widget.app.autoLock.setPlaying(playing);
    if (!playing) {
      _hudHideTimer?.cancel();
      if (!_hudVisible) _hudVisible = true;
    } else if (_hudVisible &&
        (_hudHideTimer == null || !_hudHideTimer!.isActive)) {
      _scheduleHudAutoHide();
    }
    if (mounted) setState(() {});
  }

  void _showHudTemporarily() {
    if (!_hudVisible && mounted) {
      setState(() => _hudVisible = true);
    }
    _scheduleHudAutoHide();
  }

  void _toggleHud() {
    setState(() => _hudVisible = !_hudVisible);
    if (_hudVisible) {
      _scheduleHudAutoHide();
    } else {
      _hudHideTimer?.cancel();
    }
  }

  void _scheduleHudAutoHide() {
    _hudHideTimer?.cancel();
    if (!(_video?.isPlaying ?? false)) return;
    _hudHideTimer = Timer(const Duration(seconds: 3), () {
      if (mounted && (_video?.isPlaying ?? false) && _hudVisible) {
        setState(() => _hudVisible = false);
      }
    });
  }

  void _showStatus(String message) {
    _statusTimer?.cancel();
    if (!mounted) return;
    setState(() => _statusMessage = message);
    _statusTimer = Timer(const Duration(seconds: 4), () {
      if (mounted) setState(() => _statusMessage = null);
    });
  }

  Future<void> _toggleFullscreen() async {
    final next = !_isFullscreen;
    setState(() => _isFullscreen = next);
    _showHudTemporarily();
    try {
      if (next) {
        await defaultEnterNativeFullscreen();
      } else {
        await defaultExitNativeFullscreen();
      }
    } catch (_) {
      // Fallback for headless tests or platforms without native fullscreen channel.
    }
  }

  Future<void> _exitFullscreenIfNeeded() async {
    if (!_isFullscreen) return;
    _isFullscreen = false;
    try {
      await defaultExitNativeFullscreen();
    } catch (_) {}
  }

  Future<void> _seekBy(Duration delta) async {
    final video = _video;
    if (video == null) return;
    var target = video.position + delta;
    if (target.isNegative) target = Duration.zero;
    if (video.duration > Duration.zero && target > video.duration) {
      target = video.duration;
    }
    await video.seek(target);
    _showHudTemporarily();
  }

  Future<void> _captureThumbnail() async {
    final video = _video;
    if (video == null || _capturingThumb) return;
    final entry = _currentEntry;
    setState(() => _capturingThumb = true);
    _showHudTemporarily();
    try {
      final bytes = await video.captureFrameJpeg();
      if (bytes == null || bytes.isEmpty) {
        _showStatus('Could not capture video frame.');
        return;
      }
      try {
        await widget.app.backend.saveVideoThumb(entry.id, bytes);
      } finally {
        // Wipe temporary screenshot buffer in RAM.
        bytes.fillRange(0, bytes.length, 0);
      }
      widget.app.notifyThumbUpdated(entry.id);
      _showStatus('Saved current frame as thumbnail.');
    } catch (e) {
      _showStatus(PyxisUiError.from(e).message);
    } finally {
      if (mounted) setState(() => _capturingThumb = false);
    }
  }

  KeyEventResult _onKeyEvent(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent) return KeyEventResult.ignored;
    widget.app.autoLock.recordActivity();
    final key = event.logicalKey;
    final keys = HardwareKeyboard.instance.logicalKeysPressed;
    final shift =
        keys.contains(LogicalKeyboardKey.shiftLeft) ||
        keys.contains(LogicalKeyboardKey.shiftRight);

    if (key == LogicalKeyboardKey.escape) {
      if (_isFullscreen) {
        unawaited(_toggleFullscreen());
      } else {
        Navigator.of(context).pop();
      }
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.keyF) {
      unawaited(_toggleFullscreen());
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.space) {
      unawaited(_video?.playOrPause());
      _showHudTemporarily();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.pageDown ||
        key == LogicalKeyboardKey.keyN ||
        (shift && key == LogicalKeyboardKey.arrowRight)) {
      _goToIndex(_currentIndex + 1);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.pageUp ||
        key == LogicalKeyboardKey.keyP ||
        (shift && key == LogicalKeyboardKey.arrowLeft)) {
      _goToIndex(_currentIndex - 1);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.arrowRight && _video != null) {
      unawaited(_seekBy(const Duration(seconds: 5)));
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.arrowLeft && _video != null) {
      unawaited(_seekBy(const Duration(seconds: -5)));
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  @override
  void dispose() {
    _openSeq++;
    _hudHideTimer?.cancel();
    _statusTimer?.cancel();
    unawaited(_exitFullscreenIfNeeded());
    widget.app.removeListener(_onAppChanged);
    widget.app.autoLock.setPlaying(false);
    final video = _video;
    if (video != null) {
      video.removeListener(_onVideoChanged);
      unawaited(video.stopOnLock());
    }
    _pageCtrl.dispose();
    _focusNode.dispose();
    super.dispose();
  }

  Widget _buildVideoPage(
    FfiEntryInfo pageEntry,
    bool isActive,
    VideoController? vc,
  ) {
    final media = widget.app.mediaSession;
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 4),
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: _toggleHud,
        onDoubleTap: _toggleFullscreen,
        child: Center(
          child: isActive && vc != null
              ? Video(
                  key: _videoWidgetKey,
                  controller: vc,
                  // `NoVideoControls` is an untyped `null` constant in
                  // media_kit_video; the cast gives it the analyzer-visible
                  // type the parameter expects.
                  controls: NoVideoControls as VideoControlsBuilder?,
                )
              : Stack(
                  fit: StackFit.expand,
                  alignment: Alignment.center,
                  children: [
                    if (media != null)
                      Image(
                        image: media.thumbnailProvider(
                          pageEntry.id,
                          cacheBuster: widget.app.thumbVersion(pageEntry.id),
                        ),
                        fit: BoxFit.contain,
                        gaplessPlayback: true,
                        errorBuilder: (_, _, _) => const SizedBox.shrink(),
                      ),
                    Center(
                      child: Container(
                        padding: const EdgeInsets.all(20),
                        decoration: BoxDecoration(
                          color: PyxisPalette.of(context).overlay,
                          borderRadius: BorderRadius.circular(14),
                        ),
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            PyxisIcon(
                              'film',
                              size: 40,
                              color: PyxisPalette.of(context).muted,
                            ),
                            const SizedBox(height: 10),
                            Text(
                              pageEntry.name,
                              style: TextStyle(
                                color: PyxisPalette.of(context).muted,
                              ),
                              textAlign: TextAlign.center,
                            ),
                          ],
                        ),
                      ),
                    ),
                  ],
                ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    // The black media backdrop stays in every theme on purpose, so this
    // screen always reads the user's DARK palette for its HUD — the dark text
    // a Light theme would give is unreadable on black. PyxisMediaDarkTheme
    // below makes every descendant resolve the same dark tokens.
    final p = PyxisPalette.from(
      brightness: Brightness.dark,
      darkSurface: widget.app.darkSurface,
      accent: widget.app.accentPreset,
      customAccentHex: widget.app.customAccentHex,
    );
    final entry = _currentEntry;
    final video = _video;
    final vc = video?.videoController;
    final dur = video?.duration ?? Duration.zero;
    final maxMs = dur.inMilliseconds > 0 ? dur.inMilliseconds.toDouble() : 1.0;
    final isWide = MediaQuery.sizeOf(context).width >= 560;
    final topPad = MediaQuery.paddingOf(context).top;
    final bottomPad = MediaQuery.paddingOf(context).bottom;
    final hasPrev = _currentIndex > 0;
    final hasNext = _currentIndex + 1 < _videos.length;

    return PyxisMediaDarkTheme(
      app: widget.app,
      child: PopScope(
        canPop: !_isFullscreen,
        onPopInvokedWithResult: (didPop, _) {
          if (!didPop && _isFullscreen) {
            unawaited(_toggleFullscreen());
          }
        },
        child: Focus(
          focusNode: _focusNode,
          autofocus: true,
          onKeyEvent: _onKeyEvent,
          child: Scaffold(
            backgroundColor: Colors.black,
            body: MouseRegion(
              onHover: (_) => _showHudTemporarily(),
              child: Stack(
                children: [
                  // Full-bleed swipeable PageView of videos
                  Positioned.fill(
                    child: PageView.builder(
                      controller: _pageCtrl,
                      physics: const BouncingScrollPhysics(),
                      itemCount: _videos.length,
                      onPageChanged: _onPageChanged,
                      itemBuilder: (context, index) => _buildVideoPage(
                        _videos[index],
                        index == _currentIndex,
                        vc,
                      ),
                    ),
                  ),

                  // Top floating HUD bar
                  Positioned(
                    top: 0,
                    left: 0,
                    right: 0,
                    child: IgnorePointer(
                      ignoring: !_hudVisible,
                      child: AnimatedOpacity(
                        opacity: _hudVisible ? 1.0 : 0.0,
                        duration: const Duration(milliseconds: 180),
                        child: Container(
                          decoration: const BoxDecoration(
                            gradient: LinearGradient(
                              begin: Alignment.topCenter,
                              end: Alignment.bottomCenter,
                              colors: [Color(0xDD000000), Color(0x00000000)],
                            ),
                          ),
                          padding: EdgeInsets.fromLTRB(8, topPad + 6, 8, 16),
                          child: Row(
                            children: [
                              IconButton(
                                icon: const PyxisIcon('arrow-left', size: 20),
                                tooltip: _isFullscreen
                                    ? 'Exit fullscreen (Esc)'
                                    : 'Back (Esc)',
                                onPressed: () {
                                  if (_isFullscreen) {
                                    unawaited(_toggleFullscreen());
                                  } else {
                                    Navigator.of(context).pop();
                                  }
                                },
                              ),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  mainAxisSize: MainAxisSize.min,
                                  children: [
                                    Text(
                                      entry.name,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(
                                        fontSize: 15,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                    Text(
                                      '${_videos.length > 1 ? '${_currentIndex + 1} / ${_videos.length} · ' : ''}'
                                      '${formatSize(entry.size.toInt())}'
                                      '${video != null ? (video.usesInMemoryStream ? ' · In-memory stream' : ' · Local stream') : ''}',
                                      style: TextStyle(
                                        fontSize: 11,
                                        color: p.muted,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                              if (video != null)
                                IconButton(
                                  icon: _capturingThumb
                                      ? const SizedBox(
                                          width: 18,
                                          height: 18,
                                          child: CircularProgressIndicator(
                                            strokeWidth: 2,
                                          ),
                                        )
                                      : const PyxisIcon('image-plus', size: 19),
                                  tooltip: 'Save current frame as thumbnail',
                                  onPressed: _capturingThumb
                                      ? null
                                      : _captureThumbnail,
                                ),
                              if (!isPyxisOs && widget.onExportEntry != null)
                                IconButton(
                                  icon: const PyxisIcon('folder-up', size: 19),
                                  tooltip: 'Export',
                                  onPressed: () =>
                                      unawaited(widget.onExportEntry!(entry)),
                                ),
                              IconButton(
                                icon: PyxisIcon(
                                  _isFullscreen ? 'x' : 'maximize',
                                  size: 19,
                                ),
                                tooltip: _isFullscreen
                                    ? 'Exit fullscreen (F)'
                                    : 'Fullscreen (F)',
                                onPressed: _toggleFullscreen,
                              ),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ),

                  // Left / Right previous & next video buttons
                  if (_videos.length > 1) ...[
                    if (hasPrev)
                      Positioned(
                        left: 10,
                        top: 0,
                        bottom: 0,
                        child: IgnorePointer(
                          ignoring: !_hudVisible,
                          child: AnimatedOpacity(
                            opacity: _hudVisible ? 1.0 : 0.0,
                            duration: const Duration(milliseconds: 180),
                            child: Center(
                              child: IconButton.filledTonal(
                                style: IconButton.styleFrom(
                                  backgroundColor: p.overlay,
                                ),
                                icon: const PyxisIcon('chevron-left', size: 22),
                                tooltip: 'Previous video (P)',
                                onPressed: () => _goToIndex(_currentIndex - 1),
                              ),
                            ),
                          ),
                        ),
                      ),
                    if (hasNext)
                      Positioned(
                        right: 10,
                        top: 0,
                        bottom: 0,
                        child: IgnorePointer(
                          ignoring: !_hudVisible,
                          child: AnimatedOpacity(
                            opacity: _hudVisible ? 1.0 : 0.0,
                            duration: const Duration(milliseconds: 180),
                            child: Center(
                              child: IconButton.filledTonal(
                                style: IconButton.styleFrom(
                                  backgroundColor: p.overlay,
                                ),
                                icon: const PyxisIcon(
                                  'chevron-right',
                                  size: 22,
                                ),
                                tooltip: 'Next video (N)',
                                onPressed: () => _goToIndex(_currentIndex + 1),
                              ),
                            ),
                          ),
                        ),
                      ),
                  ],

                  // Error / status banners (always visible when present)
                  if (_problemNote != null ||
                      video?.errorMessage != null ||
                      _statusMessage != null)
                    Positioned(
                      top: topPad + 64,
                      left: 16,
                      right: 16,
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          if (_problemNote != null ||
                              video?.errorMessage != null)
                            Container(
                              width: double.infinity,
                              padding: const EdgeInsets.all(10),
                              decoration: BoxDecoration(
                                color: p.danger.withValues(alpha: 0.22),
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(
                                  color: p.danger.withValues(alpha: 0.5),
                                ),
                              ),
                              child: Text(
                                _problemNote ?? video!.errorMessage!,
                                style: TextStyle(color: p.danger, fontSize: 13),
                              ),
                            ),
                          if (_statusMessage != null) ...[
                            const SizedBox(height: 6),
                            Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 14,
                                vertical: 8,
                              ),
                              decoration: BoxDecoration(
                                color: p.panel2.withValues(alpha: 0.94),
                                borderRadius: BorderRadius.circular(20),
                                border: Border.all(color: p.line),
                              ),
                              child: Text(
                                _statusMessage!,
                                style: const TextStyle(fontSize: 13),
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),

                  // Bottom floating transport controls
                  Positioned(
                    bottom: 0,
                    left: 0,
                    right: 0,
                    child: IgnorePointer(
                      ignoring: !_hudVisible,
                      child: AnimatedOpacity(
                        opacity: _hudVisible ? 1.0 : 0.0,
                        duration: const Duration(milliseconds: 180),
                        child: Container(
                          decoration: const BoxDecoration(
                            gradient: LinearGradient(
                              begin: Alignment.bottomCenter,
                              end: Alignment.topCenter,
                              colors: [Color(0xE6000000), Color(0x00000000)],
                            ),
                          ),
                          padding: EdgeInsets.fromLTRB(
                            14,
                            20,
                            14,
                            bottomPad + 10,
                          ),
                          child: Column(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              ValueListenableBuilder<Duration>(
                                valueListenable:
                                    video?.positionNotifier ??
                                    const _ZeroDurationListenable(),
                                builder: (context, pos, _) {
                                  final curMs = pos.inMilliseconds
                                      .toDouble()
                                      .clamp(0.0, maxMs);
                                  return Row(
                                    children: [
                                      Text(
                                        formatDuration(pos),
                                        style: TextStyle(
                                          fontFamily: 'monospace',
                                          fontSize: 12,
                                          color: p.muted,
                                        ),
                                      ),
                                      Expanded(
                                        child: Slider(
                                          value: curMs,
                                          max: maxMs,
                                          onChanged: video == null
                                              ? null
                                              : (ms) {
                                                  _showHudTemporarily();
                                                  unawaited(
                                                    video.seek(
                                                      Duration(
                                                        milliseconds: ms
                                                            .round(),
                                                      ),
                                                    ),
                                                  );
                                                },
                                        ),
                                      ),
                                      Text(
                                        formatDuration(dur),
                                        style: TextStyle(
                                          fontFamily: 'monospace',
                                          fontSize: 12,
                                          color: p.muted,
                                        ),
                                      ),
                                    ],
                                  );
                                },
                              ),
                              Row(
                                mainAxisAlignment: MainAxisAlignment.center,
                                children: [
                                  IconButton(
                                    icon: const PyxisIcon(
                                      'rotate-ccw',
                                      size: 18,
                                    ),
                                    tooltip: 'Back 10s',
                                    onPressed: video == null
                                        ? null
                                        : () => unawaited(
                                            _seekBy(
                                              const Duration(seconds: -10),
                                            ),
                                          ),
                                  ),
                                  const SizedBox(width: 4),
                                  FilledButton.icon(
                                    onPressed: video == null
                                        ? null
                                        : () {
                                            unawaited(video.playOrPause());
                                            _showHudTemporarily();
                                          },
                                    icon: PyxisIcon(
                                      (video?.isPlaying ?? false)
                                          ? 'x'
                                          : 'play',
                                      size: 16,
                                      color: p.onAccent,
                                    ),
                                    label: Text(
                                      (video?.isPlaying ?? false)
                                          ? 'Pause'
                                          : 'Play',
                                    ),
                                  ),
                                  const SizedBox(width: 4),
                                  IconButton(
                                    icon: const PyxisIcon(
                                      'rotate-cw',
                                      size: 18,
                                    ),
                                    tooltip: 'Forward 10s',
                                    onPressed: video == null
                                        ? null
                                        : () => unawaited(
                                            _seekBy(
                                              const Duration(seconds: 10),
                                            ),
                                          ),
                                  ),
                                  if (isWide) ...[
                                    const SizedBox(width: 14),
                                    Text(
                                      'Vol',
                                      style: TextStyle(
                                        fontSize: 12,
                                        color: p.muted,
                                      ),
                                    ),
                                    SizedBox(
                                      width: 100,
                                      child: Slider(
                                        value: _volume,
                                        min: 0,
                                        max: 100,
                                        onChanged: video == null
                                            ? null
                                            : (v) {
                                                _showHudTemporarily();
                                                setState(() => _volume = v);
                                                unawaited(video.setVolume(v));
                                              },
                                      ),
                                    ),
                                  ],
                                  const SizedBox(width: 8),
                                  IconButton(
                                    icon: PyxisIcon(
                                      _isFullscreen ? 'x' : 'maximize',
                                      size: 18,
                                    ),
                                    tooltip: _isFullscreen
                                        ? 'Exit fullscreen (F)'
                                        : 'Fullscreen (F)',
                                    onPressed: _toggleFullscreen,
                                  ),
                                ],
                              ),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _ZeroDurationListenable implements ValueListenable<Duration> {
  const _ZeroDurationListenable();

  @override
  Duration get value => Duration.zero;

  @override
  void addListener(VoidCallback listener) {}

  @override
  void removeListener(VoidCallback listener) {}
}
