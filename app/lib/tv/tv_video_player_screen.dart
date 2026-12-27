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

/// Instantaneous scrub speed and tier label while holding D-pad Left/Right.
@immutable
class TvScrubRate {
  const TvScrubRate({
    required this.secondsPerSecond,
    required this.tierLabel,
  });

  final double secondsPerSecond;
  final String tierLabel;
}

/// Computes the accelerating scrub velocity for a sustained Left/Right hold of
/// [holdElapsed] on a video of length [totalDuration].
///
/// Escalates smoothly across 5 speed tiers (up to 8 min/s on long movies) while
/// capping proportionally on short videos so scrubbing remains controllable.
TvScrubRate tvScrubRateForHold(Duration holdElapsed, Duration totalDuration) {
  final secs = holdElapsed.inMilliseconds / 1000.0;
  final (double rawSpeed, String label) = switch (secs) {
    < 1.0 => (15.0, '1x'),
    < 2.2 => (45.0, '2x'),
    < 3.8 => (120.0, '3x'),
    < 5.6 => (240.0, '4x'),
    _ => (480.0, '5x'),
  };
  if (totalDuration > Duration.zero) {
    final maxSpeed = (totalDuration.inSeconds / 10.0).clamp(10.0, 480.0);
    if (rawSpeed > maxSpeed) {
      return TvScrubRate(secondsPerSecond: maxSpeed, tierLabel: label);
    }
  }
  return TvScrubRate(secondsPerSecond: rawSpeed, tierLabel: label);
}

/// Formats a signed seek offset such as `+10s`, `-1m 30s`, or `+1h 02m 15s`.
String formatTvSeekDelta(Duration delta) {
  final sign = delta.isNegative ? '-' : '+';
  final totalSecs = delta.inSeconds.abs();
  final hours = totalSecs ~/ 3600;
  final mins = (totalSecs % 3600) ~/ 60;
  final secs = totalSecs % 60;
  if (hours > 0) {
    final mm = mins.toString().padLeft(2, '0');
    final ss = secs.toString().padLeft(2, '0');
    return '$sign${hours}h ${mm}m ${ss}s';
  }
  if (mins > 0) {
    if (secs == 0) return '$sign${mins}m';
    final ss = secs.toString().padLeft(2, '0');
    return '$sign${mins}m ${ss}s';
  }
  return '$sign${secs}s';
}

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
  static const int _kScrubTickMs = 100;
  static const int _kHoldActivationMs = 300;
  static const Duration _kRapidTapWindow = Duration(milliseconds: 800);

  final FocusNode _rootFocus = FocusNode();
  Timer? _hudTimer;
  Timer? _seekBadgeTimer;
  Timer? _scrubTimer;
  Timer? _rapidTapTimer;
  Timer? _backDedupeTimer;

  late int _currentIndex;
  bool _hudVisible = true;
  bool _drawerOpen = false;
  bool _popped = false;
  bool _backDedupeActive = false;
  String? _seekBadge;
  String? _seekSubBadge;

  // Hold-to-scrub & rapid-tap state. Scrubbing previews along the progress bar
  // smoothly and issues a single `video.seek` on key release to avoid SFTP
  // range-request storms.
  LogicalKeyboardKey? _scrubKey;
  int _scrubDir = 0; // -1 rewind, +1 forward, 0 inactive
  int _scrubHoldMs = 0;
  bool _scrubAccelerating = false;
  Duration _scrubAnchor = Duration.zero;
  Duration? _scrubTarget;
  String? _scrubTierLabel;
  Duration? _recentCommittedTarget;
  Duration _recentCommittedAnchor = Duration.zero;

  // Fallback state used when `app.mediaSession == null` (headless tests).
  bool _mockPlaying = true;
  Duration _mockPosition = Duration.zero;
  final Duration _mockDuration = const Duration(minutes: 60);
  double _mockRate = 1.0;

  PyxisVideoController? get _video => widget.app.mediaSession?.video;

  FfiEntryInfo get _currentEntry => widget.playlist[_currentIndex];

  bool get _isPlaying => _video?.isPlaying ?? _mockPlaying;
  Duration get _position => _video?.position ?? _mockPosition;
  Duration get _duration => _video?.duration ?? _mockDuration;
  double get _rate => _video?.rate ?? _mockRate;
  bool get _isScrubbing => _scrubTarget != null;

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
    _scrubTimer?.cancel();
    _rapidTapTimer?.cancel();
    _backDedupeTimer?.cancel();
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
      if (mounted && !_drawerOpen && !_isScrubbing && _hudVisible) {
        setState(() => _hudVisible = false);
      }
    });
  }

  void _flashSeekBadge(String label, {String? subtitle}) {
    _seekBadgeTimer?.cancel();
    setState(() {
      _seekBadge = label;
      _seekSubBadge = subtitle;
    });
    _seekBadgeTimer = Timer(const Duration(milliseconds: 900), () {
      if (mounted && !_isScrubbing) {
        setState(() {
          _seekBadge = null;
          _seekSubBadge = null;
        });
      }
    });
  }

  Duration _clampPosition(Duration raw) {
    if (raw < Duration.zero) return Duration.zero;
    final maxDur = _duration;
    if (maxDur > Duration.zero && raw > maxDur) return maxDur;
    return raw;
  }

  void _beginScrub(
    LogicalKeyboardKey key, {
    required int dir,
    required Duration initialStep,
  }) {
    widget.app.autoLock.recordActivity();
    _showHud(keepOpen: true);
    _seekBadgeTimer?.cancel();
    _scrubTimer?.cancel();

    // If the user taps repeatedly within the rapid-tap window, stack onto the
    // recent seek target instead of fighting mpv's lagging position stream.
    final basePos = _recentCommittedTarget ?? _position;
    final anchor = _recentCommittedTarget != null
        ? _recentCommittedAnchor
        : _position;
    final firstTarget = _clampPosition(
      basePos + Duration(milliseconds: initialStep.inMilliseconds * dir),
    );
    final totalDelta = firstTarget - anchor;

    setState(() {
      _scrubKey = key;
      _scrubDir = dir;
      _scrubHoldMs = 0;
      _scrubAccelerating = false;
      _scrubAnchor = anchor;
      _scrubTarget = firstTarget;
      _scrubTierLabel = null;
      _seekBadge = formatTvSeekDelta(totalDelta);
      _seekSubBadge = null;
    });

    _scrubTimer = Timer.periodic(
      const Duration(milliseconds: _kScrubTickMs),
      (_) => _onScrubTick(),
    );
  }

  void _onScrubTick() {
    if (!mounted || _scrubDir == 0 || _scrubTarget == null) {
      _scrubTimer?.cancel();
      return;
    }
    _scrubHoldMs += _kScrubTickMs;
    if (_scrubHoldMs < _kHoldActivationMs) return;

    widget.app.autoLock.recordActivity();
    final accelElapsed = Duration(
      milliseconds: _scrubHoldMs - _kHoldActivationMs,
    );
    final rate = tvScrubRateForHold(accelElapsed, _duration);
    final stepMs = (rate.secondsPerSecond * _kScrubTickMs).round();
    final next = _clampPosition(
      _scrubTarget! + Duration(milliseconds: stepMs * _scrubDir),
    );
    final totalDelta = next - _scrubAnchor;
    final arrow = _scrubDir > 0 ? '⏩' : '⏪';

    setState(() {
      _scrubAccelerating = true;
      _scrubTarget = next;
      _scrubTierLabel = '$arrow ${rate.tierLabel}';
      _seekBadge = formatTvSeekDelta(totalDelta);
      _seekSubBadge = '${formatDuration(next)}  ·  $arrow ${rate.tierLabel}';
    });
  }

  Future<void> _commitScrub() async {
    _scrubTimer?.cancel();
    _scrubTimer = null;
    final target = _scrubTarget;
    final anchor = _scrubAnchor;
    final badge = _seekBadge;
    final wasAccelerating = _scrubAccelerating;

    _scrubKey = null;
    _scrubDir = 0;
    _scrubHoldMs = 0;
    _scrubAccelerating = false;
    _scrubTarget = null;
    _scrubTierLabel = null;

    if (target == null) return;

    _recentCommittedTarget = target;
    _recentCommittedAnchor = anchor;
    _rapidTapTimer?.cancel();
    _rapidTapTimer = Timer(_kRapidTapWindow, () {
      _recentCommittedTarget = null;
    });

    if (mounted) {
      _flashSeekBadge(
        badge ?? formatTvSeekDelta(target - anchor),
        subtitle: wasAccelerating ? formatDuration(target) : null,
      );
      _resetHudTimer();
    }

    final video = _video;
    if (video != null) {
      await video.seek(target);
    } else if (mounted) {
      setState(() => _mockPosition = target);
    }
  }

  void _cancelScrub() {
    _scrubTimer?.cancel();
    _scrubTimer = null;
    _scrubKey = null;
    _scrubDir = 0;
    _scrubHoldMs = 0;
    _scrubAccelerating = false;
    _scrubTarget = null;
    _scrubTierLabel = null;
    if (mounted) {
      setState(() {
        _seekBadge = null;
        _seekSubBadge = null;
      });
      _resetHudTimer();
    }
  }

  Future<void> _togglePlayPause() async {
    if (_isScrubbing) {
      await _commitScrub();
      return;
    }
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
    _cancelScrub();
    _recentCommittedTarget = null;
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

  /// Handles both hardware `goBack`/`escape` keys and Android 14 `PopScope`
  /// system back callbacks, deduplicating double-delivery on a single press.
  void _handleBackAction() {
    if (_backDedupeActive || _popped) return;
    _backDedupeActive = true;
    _backDedupeTimer?.cancel();
    _backDedupeTimer = Timer(const Duration(milliseconds: 80), () {
      _backDedupeActive = false;
    });

    if (_isScrubbing) {
      _cancelScrub();
      return;
    }
    if (_drawerOpen) {
      _toggleDrawer(false);
      return;
    }
    if (_hudVisible) {
      _hudTimer?.cancel();
      setState(() => _hudVisible = false);
      return;
    }
    _exitPlayer();
  }

  KeyEventResult _handleKeyEvent(FocusNode node, KeyEvent event) {
    final key = event.logicalKey;

    // Handle active hold-to-scrub release / repeat first.
    if (_scrubKey != null && key == _scrubKey) {
      if (event is KeyRepeatEvent) {
        return KeyEventResult.handled;
      }
      if (event is KeyUpEvent) {
        unawaited(_commitScrub());
        return KeyEventResult.handled;
      }
    }

    if (event is! KeyDownEvent) return KeyEventResult.ignored;

    if (isTvBackKey(key)) {
      _handleBackAction();
      return KeyEventResult.handled;
    }

    if (key == LogicalKeyboardKey.mediaStop) {
      _cancelScrub();
      _exitPlayer();
      return KeyEventResult.handled;
    }

    if (key == LogicalKeyboardKey.mediaPlayPause ||
        (!_drawerOpen && isTvActivateKey(key))) {
      unawaited(_togglePlayPause());
      return KeyEventResult.handled;
    }

    if (key == LogicalKeyboardKey.mediaRewind) {
      _beginScrub(key, dir: -1, initialStep: const Duration(seconds: 30));
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.mediaFastForward) {
      _beginScrub(key, dir: 1, initialStep: const Duration(seconds: 30));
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
        _beginScrub(key, dir: -1, initialStep: const Duration(seconds: 10));
        return KeyEventResult.handled;
      }
      if (key == LogicalKeyboardKey.arrowRight) {
        _beginScrub(key, dir: 1, initialStep: const Duration(seconds: 10));
        return KeyEventResult.handled;
      }
      if (key == LogicalKeyboardKey.arrowUp ||
          key == LogicalKeyboardKey.arrowDown) {
        if (_isScrubbing) _cancelScrub();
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

          return PopScope(
            canPop: false,
            onPopInvokedWithResult: (didPop, _) {
              if (!didPop) _handleBackAction();
            },
            child: Focus(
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
                          key: const Key('tv_video_seek_badge'),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 26,
                            vertical: 14,
                          ),
                          decoration: BoxDecoration(
                            color: p.overlay,
                            borderRadius: BorderRadius.circular(14),
                            border: Border.all(color: p.accent, width: 2),
                          ),
                          child: Column(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Text(
                                _seekBadge!,
                                style: TextStyle(
                                  color: p.text,
                                  fontSize: 30,
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                              if (_seekSubBadge != null) ...[
                                const SizedBox(height: 4),
                                Text(
                                  _seekSubBadge!,
                                  style: TextStyle(
                                    color: p.accent,
                                    fontSize: 15,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                              ],
                            ],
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
                  if (_scrubTarget != null)
                    _buildProgressRow(p, _scrubTarget!, scrubbing: true)
                  else if (posListenable != null)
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
                        _scrubTierLabel != null
                            ? 'Scrubbing $_scrubTierLabel'
                            : (_isPlaying ? 'Playing' : 'Paused'),
                        style: TextStyle(
                          color: p.accent,
                          fontWeight: FontWeight.w700,
                          fontSize: 15,
                        ),
                      ),
                      const SizedBox(width: 16),
                      Expanded(
                        child: Text(
                          'OK: Play/Pause · ◀/▶: Tap ±10s, Hold to accelerate · ▲/▼: Tracks & Speed · Back: Hide HUD',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(color: p.muted, fontSize: 13),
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

  Widget _buildProgressRow(
    PyxisPalette p,
    Duration pos, {
    bool scrubbing = false,
  }) {
    final totalMs = _duration.inMilliseconds;
    final frac = totalMs > 0
        ? (pos.inMilliseconds / totalMs).clamp(0.0, 1.0)
        : 0.0;
    final bufMs = _video?.bufferNotifier.value.inMilliseconds ?? 0;
    final bufFrac = totalMs > 0 ? (bufMs / totalMs).clamp(0.0, 1.0) : 0.0;
    return Column(
      children: [
        LayoutBuilder(
          builder: (context, constraints) {
            final width = constraints.maxWidth;
            final thumbX = (width * frac).clamp(0.0, width);
            return SizedBox(
              height: 18,
              child: Stack(
                alignment: Alignment.centerLeft,
                children: [
                  ClipRRect(
                    borderRadius: BorderRadius.circular(4),
                    child: Container(
                      height: scrubbing ? 10 : 8,
                      width: width,
                      color: p.panel2,
                      child: Stack(
                        children: [
                          if (bufFrac > frac)
                            FractionallySizedBox(
                              widthFactor: bufFrac,
                              child: Container(
                                color: p.accent.withValues(alpha: 0.28),
                              ),
                            ),
                          FractionallySizedBox(
                            widthFactor: frac,
                            child: Container(color: p.accent),
                          ),
                        ],
                      ),
                    ),
                  ),
                  if (scrubbing)
                    Positioned(
                      left: (thumbX - 9).clamp(0.0, (width - 18).clamp(0.0, width)),
                      child: Container(
                        width: 18,
                        height: 18,
                        decoration: BoxDecoration(
                          color: p.text,
                          shape: BoxShape.circle,
                          border: Border.all(color: p.accent, width: 3),
                          boxShadow: [
                            BoxShadow(
                              color: p.accent.withValues(alpha: 0.5),
                              blurRadius: 8,
                            ),
                          ],
                        ),
                      ),
                    ),
                ],
              ),
            );
          },
        ),
        const SizedBox(height: 8),
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Text(
              formatDuration(pos),
              style: TextStyle(
                color: scrubbing ? p.accent : p.text,
                fontWeight: scrubbing ? FontWeight.w700 : FontWeight.w500,
                fontSize: 14,
              ),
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
