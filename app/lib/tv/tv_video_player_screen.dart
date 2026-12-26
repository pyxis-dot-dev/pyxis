import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:media_kit_video/media_kit_video.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/media_theme.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/media/video_controller.dart';
import 'package:pyxis/tv/tv_theme.dart';

const List<double> _kTvVideoSpeeds = [0.75, 1.0, 1.25, 1.5, 2.0];

/// Full-screen 10-foot Android TV video player backed by [PyxisVideoController]
/// (`pyxis://` in-memory streaming).
///
/// Degrades gracefully in headless tests when `app.mediaSession == null`.
class TvVideoPlayerScreen extends StatefulWidget {
  const TvVideoPlayerScreen({
    super.key,
    required this.app,
    required this.playlist,
    required this.initialIndex,
  });

  final PyxisAppController app;
  final List<FfiEntryInfo> playlist;
  final int initialIndex;

  @override
  State<TvVideoPlayerScreen> createState() => _TvVideoPlayerScreenState();
}

class _TvVideoPlayerScreenState extends State<TvVideoPlayerScreen> {
  static const Duration _kHudAutoHide = Duration(seconds: 4);

  final FocusNode _rootFocus = FocusNode();
  Timer? _hudTimer;
  Timer? _seekBadgeTimer;

  late int _currentIndex;
  bool _hudVisible = true;
  bool _drawerOpen = false;
  bool _popped = false;
  String? _seekBadge;

  // Fallback state used when `app.mediaSession == null` (headless tests).
  bool _mockPlaying = true;
  Duration _mockPosition = Duration.zero;
  final Duration _mockDuration = const Duration(minutes: 10);
  double _mockRate = 1.0;

  PyxisVideoController? get _video => widget.app.mediaSession?.video;

  FfiEntryInfo get _currentEntry => widget.playlist[_currentIndex];

  bool get _isPlaying => _video?.isPlaying ?? _mockPlaying;
  Duration get _position => _video?.position ?? _mockPosition;
  Duration get _duration => _video?.duration ?? _mockDuration;
  double get _rate => _video?.rate ?? _mockRate;

  String _baseName(String path) {
    final idx = path.lastIndexOf('/');
    return idx >= 0 ? path.substring(idx + 1) : path;
  }

  @override
  void initState() {
    super.initState();
    _currentIndex = widget.playlist.isEmpty
        ? 0
        : widget.initialIndex.clamp(0, widget.playlist.length - 1);
    widget.app.addListener(_onAppStateChanged);
    _video?.addListener(_onVideoChanged);
    _openCurrent();
    _resetHudTimer();
  }

  @override
  void dispose() {
    _hudTimer?.cancel();
    _seekBadgeTimer?.cancel();
    widget.app.removeListener(_onAppStateChanged);
    _video?.removeListener(_onVideoChanged);
    widget.app.autoLock.setPlayingSource('video', false);
    final video = _video;
    if (video != null) {
      unawaited(video.stopOnLock(forgetResumePoints: false));
    }
    _rootFocus.dispose();
    super.dispose();
  }

  void _onAppStateChanged() {
    if (widget.app.screen != AppScreen.vault && mounted && !_popped) {
      _popped = true;
      if (Navigator.of(context).canPop()) {
        Navigator.of(context).pop();
      }
    }
  }

  void _onVideoChanged() {
    widget.app.autoLock.setPlayingSource('video', _isPlaying);
    if (mounted) setState(() {});
  }

  void _openCurrent() {
    if (widget.playlist.isEmpty) return;
    final entry = _currentEntry;
    final video = _video;
    if (video != null) {
      final resumeAt = video.resumePointFor(entry.id);
      unawaited(
        video.openEntry(
          entry.id,
          fileName: entry.name,
          autoPlay: true,
          startAt: resumeAt,
        ),
      );
      widget.app.autoLock.setPlayingSource('video', true);
    } else {
      _mockPlaying = true;
      _mockPosition = Duration.zero;
      widget.app.autoLock.setPlayingSource('video', true);
    }
  }

  void _showHud({bool keepOpen = false}) {
    if (!_hudVisible) {
      setState(() => _hudVisible = true);
    }
    _hudTimer?.cancel();
    if (!keepOpen && !_drawerOpen) {
      _resetHudTimer();
    }
  }

  void _resetHudTimer() {
    _hudTimer?.cancel();
    _hudTimer = Timer(_kHudAutoHide, () {
      if (mounted && !_drawerOpen && _hudVisible) {
        setState(() => _hudVisible = false);
      }
    });
  }

  void _flashSeekBadge(String label) {
    _seekBadgeTimer?.cancel();
    setState(() => _seekBadge = label);
    _seekBadgeTimer = Timer(const Duration(milliseconds: 900), () {
      if (mounted) setState(() => _seekBadge = null);
    });
  }

  Future<void> _togglePlayPause() async {
    widget.app.autoLock.recordActivity();
    _showHud();
    final video = _video;
    if (video != null) {
      await video.playOrPause();
    } else {
      setState(() => _mockPlaying = !_mockPlaying);
      widget.app.autoLock.setPlayingSource('video', _mockPlaying);
    }
  }

  Future<void> _seekBy(Duration delta) async {
    widget.app.autoLock.recordActivity();
    _showHud();
    final raw = _position + delta;
    final maxDur = _duration;
    final clamped = raw < Duration.zero
        ? Duration.zero
        : (maxDur > Duration.zero && raw > maxDur ? maxDur : raw);
    final sign = delta.isNegative ? '-' : '+';
    _flashSeekBadge('$sign${delta.inSeconds.abs()}s');
    final video = _video;
    if (video != null) {
      await video.seek(clamped);
    } else {
      setState(() => _mockPosition = clamped);
    }
  }

  Future<void> _setRate(double rate) async {
    widget.app.autoLock.recordActivity();
    final video = _video;
    if (video != null) {
      await video.setRate(rate);
    } else {
      setState(() => _mockRate = rate);
    }
  }

  void _selectPlaylistIndex(int index) {
    if (index < 0 || index >= widget.playlist.length) return;
    setState(() {
      _currentIndex = index;
      _drawerOpen = false;
    });
    _openCurrent();
    _showHud();
  }

  void _toggleDrawer(bool open) {
    widget.app.autoLock.recordActivity();
    setState(() {
      _drawerOpen = open;
      if (open) _hudVisible = true;
    });
    if (open) {
      _hudTimer?.cancel();
    } else {
      _resetHudTimer();
    }
  }

  void _exitPlayer() {
    if (_popped) return;
    _popped = true;
    Navigator.of(context).pop();
  }

  KeyEventResult _handleKeyEvent(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent) return KeyEventResult.ignored;
    final key = event.logicalKey;

    if (isTvBackKey(key)) {
      if (_drawerOpen) {
        _toggleDrawer(false);
        return KeyEventResult.handled;
      }
      if (_hudVisible) {
        _hudTimer?.cancel();
        setState(() => _hudVisible = false);
        return KeyEventResult.handled;
      }
      _exitPlayer();
      return KeyEventResult.handled;
    }

    if (key == LogicalKeyboardKey.mediaStop) {
      _exitPlayer();
      return KeyEventResult.handled;
    }

    if (key == LogicalKeyboardKey.mediaPlayPause ||
        (!_drawerOpen && isTvActivateKey(key))) {
      unawaited(_togglePlayPause());
      return KeyEventResult.handled;
    }

    if (key == LogicalKeyboardKey.mediaRewind) {
      unawaited(_seekBy(const Duration(seconds: -30)));
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.mediaFastForward) {
      unawaited(_seekBy(const Duration(seconds: 30)));
      return KeyEventResult.handled;
    }

    if (key == LogicalKeyboardKey.mediaTrackNext &&
        _currentIndex + 1 < widget.playlist.length) {
      _selectPlaylistIndex(_currentIndex + 1);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.mediaTrackPrevious && _currentIndex > 0) {
      _selectPlaylistIndex(_currentIndex - 1);
      return KeyEventResult.handled;
    }

    if (!_drawerOpen) {
      if (key == LogicalKeyboardKey.arrowLeft) {
        unawaited(_seekBy(const Duration(seconds: -10)));
        return KeyEventResult.handled;
      }
      if (key == LogicalKeyboardKey.arrowRight) {
        unawaited(_seekBy(const Duration(seconds: 10)));
        return KeyEventResult.handled;
      }
      if (key == LogicalKeyboardKey.arrowUp ||
          key == LogicalKeyboardKey.arrowDown) {
        _toggleDrawer(true);
        return KeyEventResult.handled;
      }
    }

    return KeyEventResult.ignored;
  }

  @override
  Widget build(BuildContext context) {
    return PyxisMediaDarkTheme(
      app: widget.app,
      child: Builder(
        builder: (context) {
          final p = PyxisPalette.of(context);
          final vc = _video?.videoController;
          final error = _video?.errorMessage;

          return Focus(
            focusNode: _rootFocus,
            autofocus: true,
            onKeyEvent: _handleKeyEvent,
            child: Scaffold(
              backgroundColor: p.bg,
              body: GestureDetector(
                behavior: HitTestBehavior.opaque,
                onTap: () => _showHud(),
                child: Stack(
                  fit: StackFit.expand,
                  children: [
                    if (vc != null)
                      Center(
                        child: Video(
                          controller: vc,
                          controls: NoVideoControls as VideoControlsBuilder?,
                        ),
                      )
                    else
                      Center(
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            PyxisIcon('film', size: 64, color: p.accent),
                            const SizedBox(height: 16),
                            Text(
                              widget.playlist.isEmpty
                                  ? 'No video selected'
                                  : _baseName(_currentEntry.name),
                              style: TextStyle(
                                color: p.text,
                                fontSize: 22,
                                fontWeight: FontWeight.w700,
                              ),
                            ),
                            const SizedBox(height: 6),
                            Text(
                              _isPlaying ? 'Playing (in-memory pyxis://)' : 'Paused',
                              style: TextStyle(color: p.muted, fontSize: 15),
                            ),
                          ],
                        ),
                      ),
                    if (_seekBadge != null)
                      Center(
                        child: Container(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 24,
                            vertical: 14,
                          ),
                          decoration: BoxDecoration(
                            color: p.overlay,
                            borderRadius: BorderRadius.circular(14),
                            border: Border.all(color: p.accent, width: 2),
                          ),
                          child: Text(
                            _seekBadge!,
                            style: TextStyle(
                              color: p.text,
                              fontSize: 28,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                        ),
                      ),
                    if (error != null && error.isNotEmpty)
                      Positioned(
                        top: 32,
                        left: 48,
                        right: 48,
                        child: Container(
                          padding: const EdgeInsets.all(14),
                          decoration: BoxDecoration(
                            color: p.danger.withValues(alpha: 0.2),
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(color: p.danger),
                          ),
                          child: Text(
                            error,
                            style: TextStyle(color: p.danger, fontSize: 15),
                          ),
                        ),
                      ),
                    if (_hudVisible) _buildHudOverlay(p),
                    if (_drawerOpen) _buildOptionsDrawer(p),
                  ],
                ),
              ),
            ),
          );
        },
      ),
    );
  }

  Widget _buildHudOverlay(PyxisPalette p) {
    final posListenable = _video?.positionNotifier;
    return Positioned.fill(
      key: const Key('tv_video_hud'),
      child: Padding(
        padding: kTvOverscanPadding,
        child: Column(
          children: [
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 14),
              decoration: BoxDecoration(
                color: p.overlay,
                borderRadius: BorderRadius.circular(14),
                border: Border.all(color: p.line),
              ),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      widget.playlist.isEmpty
                          ? 'Video'
                          : _baseName(_currentEntry.name),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        color: p.text,
                        fontSize: 22,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ),
                  const SizedBox(width: 12),
                  TvBadge(
                    label: '${_rate}x',
                    color: p.panel2,
                    textColor: p.accent,
                  ),
                  const SizedBox(width: 8),
                  TvBadge(
                    label: 'pyxis:// RAM',
                    color: p.panel2,
                    textColor: p.muted,
                  ),
                ],
              ),
            ),
            const Spacer(),
            Container(
              padding: const EdgeInsets.all(20),
              decoration: BoxDecoration(
                color: p.overlay,
                borderRadius: BorderRadius.circular(14),
                border: Border.all(color: p.line),
              ),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (posListenable != null)
                    ValueListenableBuilder<Duration>(
                      valueListenable: posListenable,
                      builder: (_, pos, _) => _buildProgressRow(p, pos),
                    )
                  else
                    _buildProgressRow(p, _mockPosition),
                  const SizedBox(height: 14),
                  Row(
                    children: [
                      Text(
                        _isPlaying ? 'Playing' : 'Paused',
                        style: TextStyle(
                          color: p.accent,
                          fontWeight: FontWeight.w700,
                          fontSize: 15,
                        ),
                      ),
                      const SizedBox(width: 16),
                      Text(
                        'OK: Play/Pause · ◀/▶: ±10s · ▲/▼: Tracks & Speed · Back: Hide HUD',
                        style: TextStyle(color: p.muted, fontSize: 13),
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

  Widget _buildProgressRow(PyxisPalette p, Duration pos) {
    final totalMs = _duration.inMilliseconds;
    final frac = totalMs > 0
        ? (pos.inMilliseconds / totalMs).clamp(0.0, 1.0)
        : 0.0;
    return Column(
      children: [
        ClipRRect(
          borderRadius: BorderRadius.circular(4),
          child: LinearProgressIndicator(
            value: frac,
            minHeight: 8,
            color: p.accent,
            backgroundColor: p.panel2,
          ),
        ),
        const SizedBox(height: 8),
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Text(
              formatDuration(pos),
              style: TextStyle(color: p.text, fontSize: 14),
            ),
            Text(
              formatDuration(_duration),
              style: TextStyle(color: p.muted, fontSize: 14),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildOptionsDrawer(PyxisPalette p) {
    final video = _video;
    final audioTracks = video?.audioTracks ?? const [];
    final subtitleTracks = video?.subtitleTracks ?? const [];

    return Align(
      key: const Key('tv_video_options_drawer'),
      alignment: Alignment.centerRight,
      child: Container(
        width: 420,
        height: double.infinity,
        color: p.panel,
        padding: const EdgeInsets.all(24),
        child: FocusTraversalGroup(
          policy: ReadingOrderTraversalPolicy(),
          child: ListView(
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(
                      'Playback Options',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        color: p.text,
                        fontSize: 22,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ),
                  const SizedBox(width: 12),
                  TvActionButton(
                    label: 'Close',
                    compact: true,
                    autofocus: true,
                    onPressed: () => _toggleDrawer(false),
                  ),
                ],
              ),
              const SizedBox(height: 20),
              Text(
                'Speed',
                style: TextStyle(
                  color: p.text,
                  fontSize: 16,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  for (final speed in _kTvVideoSpeeds)
                    TvActionButton(
                      label: '${speed}x',
                      compact: true,
                      selected: (_rate - speed).abs() < 0.05,
                      onPressed: () => unawaited(_setRate(speed)),
                    ),
                ],
              ),
              const SizedBox(height: 20),
              Text(
                'Audio Tracks',
                style: TextStyle(
                  color: p.text,
                  fontSize: 16,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  TvActionButton(
                    label: 'Auto',
                    compact: true,
                    selected: (video?.audioTrackId ?? 'auto') == 'auto',
                    onPressed: video == null
                        ? null
                        : () => unawaited(video.selectAudioTrack('auto')),
                  ),
                  for (final track in audioTracks)
                    TvActionButton(
                      label: track.title?.isNotEmpty == true
                          ? track.title!
                          : (track.language ?? 'Track ${track.id}'),
                      compact: true,
                      selected: video?.audioTrackId == track.id,
                      onPressed: () => unawaited(video!.selectAudioTrack(track.id)),
                    ),
                ],
              ),
              const SizedBox(height: 20),
              Text(
                'Subtitles',
                style: TextStyle(
                  color: p.text,
                  fontSize: 16,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  TvActionButton(
                    label: 'Off',
                    compact: true,
                    selected: (video?.subtitleTrackId ?? 'no') == 'no',
                    onPressed: video == null
                        ? null
                        : () => unawaited(video.selectSubtitleTrack('no')),
                  ),
                  for (final track in subtitleTracks)
                    TvActionButton(
                      label: track.title?.isNotEmpty == true
                          ? track.title!
                          : (track.language ?? 'Sub ${track.id}'),
                      compact: true,
                      selected: video?.subtitleTrackId == track.id,
                      onPressed: () =>
                          unawaited(video!.selectSubtitleTrack(track.id)),
                    ),
                ],
              ),
              if (widget.playlist.length > 1) ...[
                const SizedBox(height: 20),
                Text(
                  'Playlist (${widget.playlist.length})',
                  style: TextStyle(
                    color: p.text,
                    fontSize: 16,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 8),
                for (var i = 0; i < widget.playlist.length; i++) ...[
                  TvFocusableCard(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 10,
                    ),
                    selected: i == _currentIndex,
                    onActivate: () => _selectPlaylistIndex(i),
                    child: Text(
                      _baseName(widget.playlist[i].name),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(color: p.text, fontSize: 14),
                    ),
                  ),
                  const SizedBox(height: 8),
                ],
              ],
            ],
          ),
        ),
      ),
    );
  }
}
