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
/// + direct in-memory `mpv_stream_cb_add_ro` decryption).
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
      Navigator.of(context).pop();
    }
  }

  void _onVideoChanged() {
    widget.app.autoLock.setPlaying(_video?.isPlaying ?? false);
    if (mounted) setState(() {});
  }

  Future<void> _captureThumbnail() async {
    final video = _video;
    if (video == null) return;
    try {
      final bytes = await video.captureFrameJpeg();
      if (bytes == null || bytes.isEmpty) {
        setState(() => _statusMessage = 'Could not capture video frame.');
        return;
      }
      await widget.app.backend.saveVideoThumb(widget.entry.id, bytes);
      widget.app.mediaCache.evict(widget.entry.id, thumb: true, full: false);
      if (mounted) {
        setState(() => _statusMessage = 'Saved current frame as thumbnail.');
      }
    } catch (e) {
      if (mounted) {
        setState(() => _statusMessage = PyxisUiError.from(e).message);
      }
    }
  }

  KeyEventResult _onKeyEvent(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent) return KeyEventResult.ignored;
    widget.app.autoLock.recordActivity();
    final key = event.logicalKey;
    if (key == LogicalKeyboardKey.escape) {
      Navigator.of(context).pop();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.space) {
      unawaited(_video?.playOrPause());
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.arrowRight && _video != null) {
      final next = _video!.position + const Duration(seconds: 5);
      unawaited(_video!.seek(next));
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.arrowLeft && _video != null) {
      final prev = _video!.position - const Duration(seconds: 5);
      unawaited(_video!.seek(prev.isNegative ? Duration.zero : prev));
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  @override
  void dispose() {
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

    return Focus(
      focusNode: _focusNode,
      autofocus: true,
      onKeyEvent: _onKeyEvent,
      child: Scaffold(
        backgroundColor: Colors.black,
        appBar: AppBar(
          backgroundColor: PyxisColors.overlay,
          title: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                widget.entry.name,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(fontSize: 15),
              ),
              Text(
                '${formatSize(widget.entry.size.toInt())}'
                '${video != null ? (video.usesInMemoryStream ? ' · In-memory stream' : ' · Local stream') : ''}',
                style: const TextStyle(fontSize: 11, color: PyxisColors.muted),
              ),
            ],
          ),
          actions: [
            if (video != null)
              IconButton(
                icon: const PyxisIcon('image-plus', size: 19),
                tooltip: 'Save current frame as thumbnail',
                onPressed: _captureThumbnail,
              ),
            if (widget.onExportEntry != null)
              IconButton(
                icon: const PyxisIcon('folder-up', size: 19),
                tooltip: 'Export',
                onPressed: () => unawaited(widget.onExportEntry!(widget.entry)),
              ),
          ],
        ),
        body: Column(
          children: [
            if (_problemNote != null || video?.errorMessage != null)
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                color: PyxisColors.danger.withValues(alpha: 0.16),
                child: Text(
                  _problemNote ?? video!.errorMessage!,
                  style: const TextStyle(color: PyxisColors.danger, fontSize: 13),
                ),
              ),
            if (_statusMessage != null)
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(8),
                color: PyxisColors.panel2,
                child: Text(
                  _statusMessage!,
                  style: const TextStyle(fontSize: 13),
                ),
              ),
            Expanded(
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
            // Transport controls
            Container(
              color: PyxisColors.overlay,
              padding: EdgeInsets.fromLTRB(
                14,
                8,
                14,
                MediaQuery.paddingOf(context).bottom + 10,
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
                              : (ms) => unawaited(
                                  video.seek(Duration(milliseconds: ms.round())),
                                ),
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
                      FilledButton.icon(
                        onPressed: video?.playOrPause,
                        icon: PyxisIcon(
                          (video?.isPlaying ?? false) ? 'x' : 'play',
                          size: 16,
                          color: PyxisColors.onAccent,
                        ),
                        label: Text(
                          (video?.isPlaying ?? false) ? 'Pause' : 'Play',
                        ),
                      ),
                      const SizedBox(width: 16),
                      const Text(
                        'Vol',
                        style: TextStyle(fontSize: 12, color: PyxisColors.muted),
                      ),
                      SizedBox(
                        width: 110,
                        child: Slider(
                          value: _volume,
                          min: 0,
                          max: 100,
                          onChanged: video == null
                              ? null
                              : (v) {
                                  setState(() => _volume = v);
                                  unawaited(video.setVolume(v));
                                },
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
