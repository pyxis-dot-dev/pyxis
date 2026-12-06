import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:media_kit_video/media_kit_video.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/media/video_controller.dart';

/// Encrypted video player screen backed by `PyxisVideoController` (`media_kit`
/// + direct in-memory `mpv_stream_cb_add_ro` decryption), with native
/// fullscreen toggle, auto-hiding overlay HUD, and in-memory thumbnail capture.
class VideoPlayerScreen extends StatefulWidget {
  const VideoPlayerScreen({
    super.key,
    required this.app,
    required this.entry,
    this.onExportEntry,
  });

  final PyxisAppController app;
  final FfiEntryInfo entry;
  final Future<void> Function(FfiEntryInfo entry)? onExportEntry;

  @override
  State<VideoPlayerScreen> createState() => _VideoPlayerScreenState();
}

class _VideoPlayerScreenState extends State<VideoPlayerScreen> {
  final FocusNode _focusNode = FocusNode();
  PyxisVideoController? _video;
  double _volume = 100.0;
  bool _isFullscreen = false;
  bool _hudVisible = true;
  bool _capturingThumb = false;
  Timer? _hudHideTimer;
  Timer? _statusTimer;
  String? _problemNote;
  String? _statusMessage;

  @override
  void initState() {
    super.initState();
    widget.app.addListener(_onAppChanged);
    final video = widget.app.mediaSession?.video;
    _video = video;
    if (video != null) {
      video.addListener(_onVideoChanged);
      unawaited(_openVideo(video));
    }
    _scheduleHudAutoHide();
  }

  Future<void> _openVideo(PyxisVideoController video) async {
    try {
      await video.openEntry(widget.entry.id, autoPlay: true);
    } catch (e) {
      if (mounted) {
        setState(() => _problemNote = PyxisUiError.from(e).toString());
      }
    }
    try {
      final problem = await widget.app.backend.videoProblem(widget.entry.id);
      if (problem != null && mounted) {
        setState(() => _problemNote = _describeProblem(problem));
      }
    } catch (_) {}
  }

  String _describeProblem(String code) => switch (code) {
        'damaged' => 'This video failed its integrity check and cannot be played.',
        'unsupported' => 'This file type is not a supported video format.',
        _ => 'Video playback reported an error ($code).',
      };

  void _onAppChanged() {
    if (widget.app.screen != AppScreen.vault && mounted) {
      unawaited(_exitFullscreenIfNeeded());
      Navigator.of(context).pop();
    }
  }

  void _onVideoChanged() {
    final playing = _video?.isPlaying ?? false;
    widget.app.autoLock.setPlaying(playing);
    if (!playing) {
      _hudHideTimer?.cancel();
      if (!_hudVisible) _hudVisible = true;
    } else if (_hudVisible && (_hudHideTimer == null || !_hudHideTimer!.isActive)) {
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
    setState(() => _capturingThumb = true);
    _showHudTemporarily();
    try {
      final bytes = await video.captureFrameJpeg();
      if (bytes == null || bytes.isEmpty) {
        _showStatus('Could not capture video frame.');
        return;
      }
      try {
        await widget.app.backend.saveVideoThumb(widget.entry.id, bytes);
      } finally {
        // Wipe temporary screenshot buffer in RAM.
        bytes.fillRange(0, bytes.length, 0);
      }
      widget.app.notifyThumbUpdated(widget.entry.id);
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
    _focusNode.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final video = _video;
    final vc = video?.videoController;
    final pos = video?.position ?? Duration.zero;
    final dur = video?.duration ?? Duration.zero;
    final maxMs = dur.inMilliseconds > 0 ? dur.inMilliseconds.toDouble() : 1.0;
    final curMs = pos.inMilliseconds.toDouble().clamp(0.0, maxMs);
    final isWide = MediaQuery.sizeOf(context).width >= 560;
    final topPad = MediaQuery.paddingOf(context).top;
    final bottomPad = MediaQuery.paddingOf(context).bottom;

    return PopScope(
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
                // Full-bleed video surface
                Positioned.fill(
                  child: GestureDetector(
                    behavior: HitTestBehavior.opaque,
                    onTap: _toggleHud,
                    onDoubleTap: _toggleFullscreen,
                    child: Center(
                      child: vc != null
                          ? Video(controller: vc, controls: NoVideoControls)
                          : Container(
                              padding: const EdgeInsets.all(24),
                              child: Column(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  const PyxisIcon(
                                    'film',
                                    size: 48,
                                    color: PyxisColors.muted,
                                  ),
                                  const SizedBox(height: 12),
                                  Text(
                                    widget.entry.name,
                                    style: const TextStyle(color: PyxisColors.muted),
                                  ),
                                ],
                              ),
                            ),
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
                              tooltip: _isFullscreen ? 'Exit fullscreen (Esc)' : 'Back (Esc)',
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
                                    widget.entry.name,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontSize: 15,
                                      fontWeight: FontWeight.w600,
                                    ),
                                  ),
                                  Text(
                                    '${formatSize(widget.entry.size.toInt())}'
                                    '${video != null ? (video.usesInMemoryStream ? ' · In-memory stream' : ' · Local stream') : ''}',
                                    style: const TextStyle(
                                      fontSize: 11,
                                      color: PyxisColors.muted,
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
                                        child: CircularProgressIndicator(strokeWidth: 2),
                                      )
                                    : const PyxisIcon('image-plus', size: 19),
                                tooltip: 'Save current frame as thumbnail',
                                onPressed: _capturingThumb ? null : _captureThumbnail,
                              ),
                            if (widget.onExportEntry != null)
                              IconButton(
                                icon: const PyxisIcon('folder-up', size: 19),
                                tooltip: 'Export',
                                onPressed: () =>
                                    unawaited(widget.onExportEntry!(widget.entry)),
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
                        if (_problemNote != null || video?.errorMessage != null)
                          Container(
                            width: double.infinity,
                            padding: const EdgeInsets.all(10),
                            decoration: BoxDecoration(
                              color: PyxisColors.danger.withValues(alpha: 0.22),
                              borderRadius: BorderRadius.circular(8),
                              border: Border.all(
                                color: PyxisColors.danger.withValues(alpha: 0.5),
                              ),
                            ),
                            child: Text(
                              _problemNote ?? video!.errorMessage!,
                              style: const TextStyle(
                                color: PyxisColors.danger,
                                fontSize: 13,
                              ),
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
                              color: PyxisColors.panel2.withValues(alpha: 0.94),
                              borderRadius: BorderRadius.circular(20),
                              border: Border.all(color: PyxisColors.line),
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
                            Row(
                              children: [
                                Text(
                                  formatDuration(pos),
                                  style: const TextStyle(
                                    fontFamily: 'monospace',
                                    fontSize: 12,
                                    color: PyxisColors.muted,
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
                                                Duration(milliseconds: ms.round()),
                                              ),
                                            );
                                          },
                                  ),
                                ),
                                Text(
                                  formatDuration(dur),
                                  style: const TextStyle(
                                    fontFamily: 'monospace',
                                    fontSize: 12,
                                    color: PyxisColors.muted,
                                  ),
                                ),
                              ],
                            ),
                            Row(
                              mainAxisAlignment: MainAxisAlignment.center,
                              children: [
                                IconButton(
                                  icon: const PyxisIcon('rotate-ccw', size: 18),
                                  tooltip: 'Back 10s',
                                  onPressed: video == null
                                      ? null
                                      : () => unawaited(
                                          _seekBy(const Duration(seconds: -10)),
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
                                    (video?.isPlaying ?? false) ? 'x' : 'play',
                                    size: 16,
                                    color: PyxisColors.onAccent,
                                  ),
                                  label: Text(
                                    (video?.isPlaying ?? false) ? 'Pause' : 'Play',
                                  ),
                                ),
                                const SizedBox(width: 4),
                                IconButton(
                                  icon: const PyxisIcon('rotate-cw', size: 18),
                                  tooltip: 'Forward 10s',
                                  onPressed: video == null
                                      ? null
                                      : () => unawaited(
                                          _seekBy(const Duration(seconds: 10)),
                                        ),
                                ),
                                if (isWide) ...[
                                  const SizedBox(width: 14),
                                  const Text(
                                    'Vol',
                                    style: TextStyle(
                                      fontSize: 12,
                                      color: PyxisColors.muted,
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
    );
  }
}
