import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:media_kit_video/media_kit_video.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/media_theme.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/player/video_hud_widgets.dart';
import 'package:pyxis/features/player/video_player_panels.dart';
import 'package:pyxis/features/player/video_seek_bar.dart';
import 'package:pyxis/media/media_problem.dart';
import 'package:pyxis/media/media_session.dart';
import 'package:pyxis/media/video_controller.dart';
import 'package:pyxis/media/video_playlist.dart';
import 'package:pyxis/media/video_thumb_queue.dart';
import 'package:pyxis/platform/pyxis_os.dart';

enum _Panel { none, playlist, settings, shortcuts }

/// The open disc image a [VideoPlayerScreen] plays from, straight out of the
/// `.iso` entry (nothing is extracted).
class DiscVideoSource {
  const DiscVideoSource({
    required this.entryId,
    required this.token,
    required this.videos,
  });

  /// The vault entry of the disc image.
  final String entryId;
  final String token;

  /// What the player can move between. `id` is not a vault id here but the
  /// item on the disc: a member index (`12`) or a DVD title (`t0`).
  final List<FfiEntryInfo> videos;

  /// The name that tells the player what [video] is: titles are VOB data.
  String fileNameOf(FfiEntryInfo video) =>
      video.id.startsWith('t') ? 'title.vob' : video.name;
}

/// Encrypted video player backed by `PyxisVideoController` (`media_kit` with
/// in-memory `mpv_stream_cb_add_ro` decryption).
///
/// Swipe or use the playlist to move between the folder's videos (shuffle,
/// repeat, autoplay with an "Up next" countdown); pinch, Ctrl+scroll or `+`/`-`
/// to zoom; speed, fit, aspect, rotation, audio and subtitle tracks and an
/// A-B loop live in the settings panel. Every playback preference stays in
/// RAM; resume points are wiped on Lock.
class VideoPlayerScreen extends StatefulWidget {
  const VideoPlayerScreen({
    super.key,
    required this.app,
    required this.entry,
    this.videos,
    this.initialIndex,
    this.onExportEntry,
  }) : disc = null;

  /// Plays videos of an open disc image. They are not vault entries, so
  /// there are no stored thumbnails, and nothing to export.
  VideoPlayerScreen.disc({
    super.key,
    required this.app,
    required DiscVideoSource source,
    required int this.initialIndex,
  }) : disc = source,
       videos = source.videos,
       entry = source.videos[initialIndex],
       onExportEntry = null;

  final PyxisAppController app;
  final DiscVideoSource? disc;
  final FfiEntryInfo entry;
  final List<FfiEntryInfo>? videos;
  final int? initialIndex;
  final Future<void> Function(FfiEntryInfo entry)? onExportEntry;

  @override
  State<VideoPlayerScreen> createState() => _VideoPlayerScreenState();
}

class _VideoPlayerScreenState extends State<VideoPlayerScreen> {
  static const int _upNextSeconds = 5;
  static const double _maxZoom = 6;
  static const double _zoomStep = 1.25;
  static const Duration _jump = Duration(seconds: 10);
  static const Duration _nudge = Duration(seconds: 5);
  static const Duration _autoCapturePosition = Duration(seconds: 2);

  final FocusNode _focusNode = FocusNode();
  final GlobalKey _videoWidgetKey = GlobalKey();
  final TransformationController _zoom = TransformationController();
  late final List<FfiEntryInfo> _videos;
  late final PageController _pageCtrl;
  late final VideoPlaylist _playlist;

  PyxisVideoController? _video;
  VideoThumbQueue? _pausedThumbQueue;
  StreamSubscription<void>? _completedSub;
  StreamSubscription<String>? _errorSub;

  double _rate = 1.0;
  double _volume = 100.0;
  bool _muted = false;
  VideoFit _fit = VideoFit.fit;
  double? _aspect;
  bool _autoplayNext = true;
  bool _showRemaining = false;

  bool _isFullscreen = false;
  bool _hudVisible = true;
  bool _capturingThumb = false;
  bool _autoCapturingThumb = false;
  bool _popped = false;
  bool _ended = false;
  bool _zoomed = false;
  bool _scrubbing = false;
  _Panel _panel = _Panel.none;
  int _openSeq = 0;
  Size _viewport = Size.zero;

  Timer? _hudHideTimer;
  Timer? _statusTimer;
  Timer? _osdTimer;
  Timer? _rippleTimer;
  Timer? _upNextTimer;
  String? _problemNote;
  String? _statusMessage;
  String? _statusActionLabel;
  VoidCallback? _statusAction;
  String? _osdText;
  String? _osdIcon;
  String? _flashIcon;
  int _flashKey = 0;
  int _rippleSide = 0;
  int _rippleSeconds = 0;
  int? _upNextIndex;
  int _upNextLeft = 0;
  double? _rateBeforeBoost;
  Offset? _doubleTapPos;
  PointerDeviceKind? _doubleTapKind;
  double _wheelAccum = 0;

  int get _currentIndex => _playlist.index;
  FfiEntryInfo get _currentEntry => _videos[_currentIndex];
  bool get _playing => _video?.isPlaying ?? false;
  bool get _hasPlaylist => _videos.length > 1;
  bool get _reducedMotion => widget.app.reducedMotion;

  /// Where stored thumbnails come from; videos on a disc image have none.
  MediaSession? get _thumbMedia =>
      widget.disc == null ? widget.app.mediaSession : null;
  double get _zoomScale => _zoom.value.getMaxScaleOnAxis();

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
    _playlist = VideoPlaylist(
      length: _videos.length,
      initialIndex: resolvedIdx.clamp(0, _videos.length - 1),
    );
    _pageCtrl = PageController(initialPage: _currentIndex);
    _zoom.addListener(_onZoomChanged);

    widget.app.addListener(_onAppChanged);
    final thumbQueue = widget.app.mediaSession?.videoThumbs;
    if (thumbQueue != null) {
      thumbQueue.pause();
      _pausedThumbQueue = thumbQueue;
    }
    final video = widget.app.mediaSession?.video;
    _video = video;
    if (video != null) {
      _rate = video.rate;
      _volume = video.volume;
      _muted = video.muted;
      video.addListener(_onVideoChanged);
      video.positionNotifier.addListener(_maybeAutoCaptureThumb);
      _completedSub = video.completed.listen((_) => _onCompleted());
      _errorSub = video.errors.listen((_) => unawaited(_recheckVideoProblem()));
      // Defer initial open until after the first frame so we never trigger
      // synchronous `setState()` during `initState()` or route mount.
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted) return;
        if (video.loopFile) unawaited(video.setLoopFile(false));
        unawaited(_openVideo(video, _currentEntry));
      });
    }
    _scheduleHudAutoHide();
  }

  // ---------------------------------------------------------------- opening

  Future<void> _openVideo(
    PyxisVideoController video,
    FfiEntryInfo target,
  ) async {
    final seq = ++_openSeq;
    _cancelUpNext();
    if (mounted) {
      setState(() {
        _problemNote = null;
        _ended = false;
      });
    }
    final disc = widget.disc;
    final key = disc == null ? target.id : '${disc.entryId}/${target.id}';
    final resume = video.resumePointFor(key);
    try {
      await video.openEntry(
        key,
        fileName: disc?.fileNameOf(target) ?? target.name,
        autoPlay: true,
        startAt: resume,
        discPath: disc == null ? null : '${disc.token}/${target.id}',
      );
    } catch (e) {
      if (mounted && seq == _openSeq) {
        setState(() => _problemNote = PyxisUiError.from(e).toString());
      }
    }
    if (seq != _openSeq) return;
    if (resume != null) {
      _showStatus(
        'Resumed at ${formatDuration(resume)}',
        actionLabel: 'Start over',
        action: () => unawaited(video.seek(Duration.zero)),
      );
    }
    await _recheckVideoProblem(seq: seq, targetId: disc?.entryId ?? target.id);
  }

  Future<void> _recheckVideoProblem({int? seq, String? targetId}) async {
    final activeSeq = seq ?? _openSeq;
    final id = targetId ?? widget.disc?.entryId ?? _currentEntry.id;
    try {
      final problem = await widget.app.backend.videoProblem(id);
      if (problem != null && mounted && activeSeq == _openSeq) {
        setState(() => _problemNote = describeMediaProblem(problem));
      }
    } catch (_) {}
  }

  void _onPageChanged(int page) {
    if (page == _currentIndex || page < 0 || page >= _videos.length) return;
    widget.app.autoLock.recordActivity();
    setState(() {
      _playlist.jumpTo(page);
      _problemNote = null;
      _statusMessage = null;
    });
    _resetZoom();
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
    if (!_pageCtrl.hasClients) {
      _onPageChanged(target);
    } else if ((target - _currentIndex).abs() == 1 && !_reducedMotion) {
      unawaited(
        _pageCtrl.animateToPage(
          target,
          duration: const Duration(milliseconds: 280),
          curve: Curves.easeOutCubic,
        ),
      );
    } else {
      // Shuffle and the playlist jump far: sliding through every page in
      // between would flash each thumbnail.
      _pageCtrl.jumpToPage(target);
    }
  }

  void _next() {
    final n = _playlist.nextIndex;
    if (n != null) _goToIndex(n);
  }

  void _previous() {
    final v = _video;
    if (v != null &&
        (v.position.inSeconds >= 3 ||
            v.positionNotifier.value.inSeconds >= 3)) {
      unawaited(v.seek(Duration.zero));
      _showHudTemporarily();
      return;
    }
    final prev = _playlist.previousIndex;
    if (prev != null) _goToIndex(prev);
  }

  // ------------------------------------------------------- end of a video

  void _onCompleted() {
    if (!mounted) return;
    final v = _video;
    if (_playlist.repeat == VideoRepeatMode.one && v != null) {
      // `loop-file` normally loops without completing; this covers a
      // completion that raced the mode change.
      unawaited(v.seek(Duration.zero).then((_) => v.play()));
      return;
    }
    final next = _playlist.nextIndex;
    if (_autoplayNext && next != null) {
      _startUpNext(next);
    } else {
      setState(() => _ended = true);
      _showHudTemporarily();
    }
  }

  void _startUpNext(int index) {
    _upNextTimer?.cancel();
    setState(() {
      _upNextIndex = index;
      _upNextLeft = _upNextSeconds;
      _hudVisible = true;
    });
    _upNextTimer = Timer.periodic(const Duration(seconds: 1), (t) {
      if (!mounted) {
        t.cancel();
      } else if (_upNextLeft <= 1) {
        t.cancel();
        _playUpNext();
      } else {
        setState(() => _upNextLeft--);
      }
    });
  }

  void _playUpNext() {
    final i = _upNextIndex;
    _cancelUpNext();
    if (i != null) _goToIndex(i);
  }

  void _cancelUpNext({bool markEnded = false}) {
    _upNextTimer?.cancel();
    _upNextTimer = null;
    if ((_upNextIndex != null || markEnded) && mounted) {
      setState(() {
        _upNextIndex = null;
        if (markEnded) _ended = true;
      });
    }
  }

  // ------------------------------------------------------------ listeners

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
    final playing = _playing;
    widget.app.autoLock.setPlaying(playing);
    if (playing && _ended) _ended = false;
    if (!playing) {
      _hudHideTimer?.cancel();
      _hudVisible = true;
    } else if (_hudVisible &&
        (_hudHideTimer == null || !_hudHideTimer!.isActive)) {
      _scheduleHudAutoHide();
    }
    _maybeAutoCaptureThumb();
    if (mounted) setState(() {});
  }

  void _onZoomChanged() {
    final zoomed = _zoomScale > 1.01;
    if (zoomed != _zoomed && mounted) setState(() => _zoomed = zoomed);
  }

  // ------------------------------------------------------------------ HUD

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
    if (!_playing || _panel != _Panel.none || _scrubbing) return;
    _hudHideTimer = Timer(const Duration(seconds: 3), () {
      if (mounted &&
          _playing &&
          _hudVisible &&
          _panel == _Panel.none &&
          !_scrubbing) {
        setState(() => _hudVisible = false);
      }
    });
  }

  void _showStatus(
    String message, {
    String? actionLabel,
    VoidCallback? action,
  }) {
    _statusTimer?.cancel();
    if (!mounted) return;
    setState(() {
      _statusMessage = message;
      _statusActionLabel = actionLabel;
      _statusAction = action;
    });
    _statusTimer = Timer(Duration(seconds: action == null ? 4 : 6), () {
      if (mounted) setState(() => _statusMessage = null);
    });
  }

  void _showOsd(String text, [String? icon]) {
    _osdTimer?.cancel();
    if (!mounted) return;
    setState(() {
      _osdText = text;
      _osdIcon = icon;
    });
    _osdTimer = Timer(const Duration(milliseconds: 1100), _hideOsd);
  }

  void _hideOsd() {
    _osdTimer?.cancel();
    if (mounted) setState(() => _osdText = null);
  }

  void _flash(String icon) {
    if (_reducedMotion) return;
    setState(() {
      _flashIcon = icon;
      _flashKey++;
    });
  }

  void _togglePanel(_Panel panel) {
    setState(() {
      _panel = _panel == panel ? _Panel.none : panel;
      if (_panel != _Panel.none) _hudVisible = true;
    });
    if (_panel == _Panel.none) {
      _scheduleHudAutoHide();
    } else {
      _hudHideTimer?.cancel();
    }
  }

  void _closePanel() {
    if (_panel == _Panel.none) return;
    setState(() => _panel = _Panel.none);
    _scheduleHudAutoHide();
  }

  // ----------------------------------------------------------- fullscreen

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

  // ------------------------------------------------------------- playback

  void _togglePlay({bool flash = false}) {
    final v = _video;
    if (v == null) return;
    widget.app.autoLock.recordActivity();
    if (_ended || _upNextIndex != null) {
      _cancelUpNext();
      setState(() => _ended = false);
      unawaited(v.seek(Duration.zero).then((_) => v.play()));
      if (flash) _flash('play');
    } else {
      if (flash) _flash(_playing ? 'pause' : 'play');
      unawaited(v.playOrPause());
    }
    _showHudTemporarily();
  }

  Future<void> _seekTo(Duration target) async {
    final video = _video;
    if (video == null) return;
    var t = target.isNegative ? Duration.zero : target;
    if (video.duration > Duration.zero && t > video.duration) {
      t = video.duration;
    }
    if (_upNextIndex != null) _cancelUpNext();
    if (_ended) setState(() => _ended = false);
    await video.seek(t);
    _showHudTemporarily();
  }

  Future<void> _seekBy(Duration delta) async {
    final video = _video;
    if (video == null) return;
    await _seekTo(video.position + delta);
  }

  void _doubleTapSeek({required bool forward}) {
    unawaited(_seekBy(forward ? _jump : -_jump));
    final side = forward ? 1 : -1;
    _rippleTimer?.cancel();
    setState(() {
      _rippleSeconds = _rippleSide == side
          ? _rippleSeconds + _jump.inSeconds
          : _jump.inSeconds;
      _rippleSide = side;
    });
    _rippleTimer = Timer(const Duration(milliseconds: 750), () {
      if (mounted) setState(() => _rippleSide = 0);
    });
  }

  String get _volumeIcon => _muted || _volume == 0
      ? 'volume-x'
      : _volume < 50
      ? 'volume-1'
      : 'volume-2';

  void _setVolume(double value) {
    final vol = value.clamp(0.0, 100.0);
    final unmute = _muted && vol > 0;
    setState(() {
      _volume = vol;
      if (unmute) _muted = false;
    });
    unawaited(_video?.setVolume(vol));
    if (unmute) unawaited(_video?.setMuted(false));
    _showOsd('Volume ${vol.round()}%', _volumeIcon);
  }

  void _toggleMute() {
    final muted = !_muted;
    setState(() => _muted = muted);
    unawaited(_video?.setMuted(muted));
    _showOsd(muted ? 'Muted' : 'Volume ${_volume.round()}%', _volumeIcon);
  }

  void _setRate(double value) {
    final rate = value.clamp(
      PyxisVideoController.minRate,
      PyxisVideoController.maxRate,
    );
    _rateBeforeBoost = null;
    setState(() => _rate = rate);
    unawaited(_video?.setRate(rate));
    _showOsd('Speed ${formatRate(rate)}', 'gauge');
  }

  void _stepRate(int direction) {
    final next = direction > 0
        ? kVideoSpeeds.where((s) => s > _rate + 0.001).firstOrNull
        : kVideoSpeeds.where((s) => s < _rate - 0.001).lastOrNull;
    if (next != null) _setRate(next);
  }

  /// Press and hold the picture for 2× until release.
  void _startBoost() {
    if (_zoomed) return;
    final v = _video;
    if (v == null || !_playing || _rate >= 2.0) return;
    _rateBeforeBoost = _rate;
    unawaited(v.setRate(2.0));
    _osdTimer?.cancel();
    setState(() {
      _osdText = '2× while held';
      _osdIcon = 'gauge';
    });
  }

  void _endBoost() {
    final prev = _rateBeforeBoost;
    if (prev == null) return;
    _rateBeforeBoost = null;
    unawaited(_video?.setRate(prev));
    _hideOsd();
  }

  void _setRepeat(VideoRepeatMode mode) {
    setState(() => _playlist.setRepeat(mode));
    unawaited(_video?.setLoopFile(mode == VideoRepeatMode.one));
    _showOsd(repeatLabel(mode), repeatIcon(mode));
  }

  void _cycleRepeat() {
    if (!_hasPlaylist) {
      _setRepeat(
        _playlist.repeat == VideoRepeatMode.one
            ? VideoRepeatMode.off
            : VideoRepeatMode.one,
      );
      return;
    }
    _setRepeat(switch (_playlist.repeat) {
      VideoRepeatMode.off => VideoRepeatMode.all,
      VideoRepeatMode.all => VideoRepeatMode.one,
      VideoRepeatMode.one => VideoRepeatMode.off,
    });
  }

  void _setShuffle(bool on) {
    if (!_hasPlaylist) return;
    setState(() => _playlist.setShuffle(on));
    _showOsd(on ? 'Shuffle on' : 'Shuffle off', 'shuffle');
  }

  void _rotate() {
    final v = _video;
    if (v == null) return;
    final next = (v.rotation + 90) % 360;
    unawaited(v.setRotation(next));
    _showOsd('Rotated $next°', 'rotate-cw-square');
  }

  void _cycleAbLoop() {
    final v = _video;
    if (v == null) return;
    final a = v.abLoopA;
    final b = v.abLoopB;
    final pos = v.position;
    if (a == null || (b == null && pos <= a)) {
      unawaited(v.setAbLoop(pos, null));
      _showOsd('Loop from ${formatDuration(pos)} · press A at the end');
    } else if (b == null) {
      unawaited(v.setAbLoop(a, pos));
      _showOsd('Looping ${formatDuration(a)} – ${formatDuration(pos)}');
    } else {
      unawaited(v.setAbLoop(null, null));
      _showOsd('Loop off');
    }
  }

  void _cycleSubtitles() {
    final v = _video;
    if (v == null) return;
    final tracks = v.subtitleTracks;
    if (tracks.isEmpty) {
      _showOsd('No subtitles', 'captions');
      return;
    }
    final ids = ['no', for (final t in tracks) t.id];
    final cur = ids.indexOf(v.subtitleTrackId);
    final next = ids[(cur + 1) % ids.length];
    unawaited(v.selectSubtitleTrack(next));
    final label = next == 'no'
        ? 'Subtitles off'
        : _subtitleChoices(v).firstWhere((c) => c.$1 == next).$2;
    _showOsd(label, 'captions');
  }

  static String _trackLabel(int i, String? title, String? language) {
    final parts = [
      if (title != null && title.isNotEmpty) title,
      if (language != null && language.isNotEmpty) language.toUpperCase(),
    ];
    return parts.isEmpty ? 'Track ${i + 1}' : parts.join(' · ');
  }

  List<VideoChoice> _audioChoices(PyxisVideoController v) => [
    for (final (i, t) in v.audioTracks.indexed)
      (t.id, _trackLabel(i, t.title, t.language)),
  ];

  List<VideoChoice> _subtitleChoices(PyxisVideoController v) => [
    for (final (i, t) in v.subtitleTracks.indexed)
      (t.id, _trackLabel(i, t.title, t.language)),
  ];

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
      widget.app.mediaSession?.markPlaybackThumbCaptureAttempted(entry.id);
      widget.app.notifyThumbUpdated(entry.id);
      _showStatus('Saved current frame as thumbnail.');
    } catch (e) {
      _showStatus(PyxisUiError.from(e).message);
    } finally {
      if (mounted) setState(() => _capturingThumb = false);
    }
  }

  void _maybeAutoCaptureThumb() {
    if (!mounted || _autoCapturingThumb || _capturingThumb) return;
    if (widget.disc != null) return;
    if (!widget.app.canAutoGenerateVideoThumbs) return;
    final video = _video;
    final media = widget.app.mediaSession;
    if (video == null || media == null) return;
    final entry = _currentEntry;
    if (video.activeEntryId != entry.id) return;
    if (media.hasAttemptedPlaybackThumbCapture(entry.id)) return;
    final width = video.videoWidth ?? 0;
    if (width <= 0) return;
    final pos = video.positionNotifier.value >= video.position
        ? video.positionNotifier.value
        : video.position;
    if (pos < _autoCapturePosition) return;

    media.markPlaybackThumbCaptureAttempted(entry.id);
    _autoCapturingThumb = true;
    final openSeq = _openSeq;
    final cacheGen = media.cache.generation;
    unawaited(
      _runAutoCaptureThumb(
        video: video,
        media: media,
        entryId: entry.id,
        openSeq: openSeq,
        cacheGen: cacheGen,
      ),
    );
  }

  Future<bool> _hasStoredThumbnail(String entryId) async {
    final cached = widget.app.mediaCache.get(entryId, isThumb: true);
    if (cached != null && cached.isNotEmpty) return true;
    try {
      final existing = await widget.app.backend.getThumbnail(entryId);
      final hasBytes = existing.bytes.isNotEmpty;
      existing.bytes.fillRange(0, existing.bytes.length, 0);
      return hasBytes;
    } catch (_) {
      return false;
    }
  }

  Future<void> _runAutoCaptureThumb({
    required PyxisVideoController video,
    required MediaSession media,
    required String entryId,
    required int openSeq,
    required int cacheGen,
  }) async {
    try {
      if (await _hasStoredThumbnail(entryId)) return;
      if (!mounted ||
          openSeq != _openSeq ||
          cacheGen != media.cache.generation ||
          !widget.app.canAutoGenerateVideoThumbs ||
          video.activeEntryId != entryId) {
        return;
      }
      final bytes = await video.captureFrameJpeg();
      if (bytes == null || bytes.isEmpty) return;
      try {
        if (!mounted ||
            openSeq != _openSeq ||
            cacheGen != media.cache.generation ||
            !widget.app.canAutoGenerateVideoThumbs) {
          return;
        }
        await widget.app.backend.saveVideoThumb(entryId, bytes);
      } finally {
        bytes.fillRange(0, bytes.length, 0);
      }
      if (mounted && cacheGen == media.cache.generation) {
        widget.app.notifyThumbUpdated(entryId);
      }
    } catch (_) {
      // Silent best-effort fallback; never spam snackbars or status banners.
    } finally {
      _autoCapturingThumb = false;
    }
  }

  // ----------------------------------------------------------------- zoom

  /// Zooms to [target] keeping [focal] (viewport coordinates, default the
  /// centre) fixed on screen, and keeps the picture covering the viewport.
  void _setZoom(double target, {Offset? focal, bool osd = true}) {
    final s = target.clamp(1.0, _maxZoom);
    if (s <= 1.0 || _viewport.isEmpty) {
      _zoom.value = Matrix4.identity();
    } else {
      final k = s / _zoomScale;
      final c = focal ?? _viewport.center(Offset.zero);
      final m = Matrix4.identity()
        ..translateByDouble(c.dx, c.dy, 0, 1)
        ..scaleByDouble(k, k, 1, 1)
        ..translateByDouble(-c.dx, -c.dy, 0, 1);
      final next = m.multiplied(_zoom.value);
      next.setTranslationRaw(
        next.storage[12].clamp(_viewport.width * (1 - s), 0.0),
        next.storage[13].clamp(_viewport.height * (1 - s), 0.0),
        0,
      );
      _zoom.value = next;
    }
    if (osd) _showOsd('Zoom ${(s * 100).round()}%', 'zoom-in');
  }

  void _resetZoom() {
    if (_zoomScale != 1.0) _zoom.value = Matrix4.identity();
  }

  /// Scroll wheel: volume; Ctrl/Cmd + wheel: zoom at the pointer. Trackpad
  /// scrolls pan instead while zoomed (InteractiveViewer does that).
  void _onPointerSignal(PointerSignalEvent event) {
    if (event is! PointerScrollEvent) return;
    GestureBinding.instance.pointerSignalResolver.register(event, (e) {
      final scroll = e as PointerScrollEvent;
      final dy = scroll.scrollDelta.dy;
      if (dy == 0) return;
      final hw = HardwareKeyboard.instance;
      if (hw.isControlPressed || hw.isMetaPressed) {
        _setZoom(
          _zoomScale * (dy < 0 ? _zoomStep : 1 / _zoomStep),
          focal: scroll.localPosition,
        );
        return;
      }
      if (scroll.kind == PointerDeviceKind.trackpad && _zoomed) return;
      if (dy.abs() >= 20) {
        _wheelAccum = 0;
        _setVolume(_volume + (dy < 0 ? 5 : -5));
        return;
      }
      _wheelAccum += dy;
      if (_wheelAccum.abs() >= 40) {
        _setVolume(_volume + (_wheelAccum < 0 ? 5 : -5));
        _wheelAccum = 0;
      }
    });
  }

  // ------------------------------------------------------------- gestures

  void _onTapVideo(PointerDeviceKind kind) {
    if (_panel != _Panel.none) {
      _closePanel();
    } else if (kind == PointerDeviceKind.mouse) {
      _togglePlay(flash: true);
    } else {
      _toggleHud();
    }
  }

  void _onDoubleTapVideo() {
    final pos = _doubleTapPos;
    final width = _viewport.width;
    if (_doubleTapKind == PointerDeviceKind.mouse ||
        pos == null ||
        width <= 0 ||
        _video == null) {
      unawaited(_toggleFullscreen());
      return;
    }
    final x = pos.dx / width;
    if (x < 0.35) {
      _doubleTapSeek(forward: false);
    } else if (x > 0.65) {
      _doubleTapSeek(forward: true);
    } else {
      unawaited(_toggleFullscreen());
    }
  }

  // ------------------------------------------------------------- keyboard

  KeyEventResult _onKeyEvent(FocusNode node, KeyEvent event) {
    final repeat = event is KeyRepeatEvent;
    if (event is! KeyDownEvent && !repeat) return KeyEventResult.ignored;
    final hw = HardwareKeyboard.instance;
    if (hw.isControlPressed || hw.isMetaPressed || hw.isAltPressed) {
      return KeyEventResult.ignored;
    }
    widget.app.autoLock.recordActivity();
    final key = event.logicalKey;
    final shift = hw.isShiftPressed;
    final ch = event.character;
    final video = _video;

    // Keys that repeat while held.
    if (key == LogicalKeyboardKey.arrowRight && !shift) {
      unawaited(_seekBy(_nudge));
    } else if (key == LogicalKeyboardKey.arrowLeft && !shift) {
      unawaited(_seekBy(-_nudge));
    } else if (key == LogicalKeyboardKey.keyL) {
      unawaited(_seekBy(_jump));
    } else if (key == LogicalKeyboardKey.keyJ) {
      unawaited(_seekBy(-_jump));
    } else if (key == LogicalKeyboardKey.arrowUp) {
      _setVolume(_volume + 5);
    } else if (key == LogicalKeyboardKey.arrowDown) {
      _setVolume(_volume - 5);
    } else if (key == LogicalKeyboardKey.period) {
      unawaited(video?.frameStep());
    } else if (key == LogicalKeyboardKey.comma) {
      unawaited(video?.frameStep(forward: false));
    } else if (repeat) {
      return KeyEventResult.ignored;
    } else if (ch == '?' || key == LogicalKeyboardKey.keyH) {
      _togglePanel(_Panel.shortcuts);
    } else if (key == LogicalKeyboardKey.escape) {
      if (_panel != _Panel.none) {
        _closePanel();
      } else if (_isFullscreen) {
        unawaited(_toggleFullscreen());
      } else {
        Navigator.of(context).pop();
      }
    } else if (key == LogicalKeyboardKey.keyF) {
      unawaited(_toggleFullscreen());
    } else if (key == LogicalKeyboardKey.space ||
        key == LogicalKeyboardKey.keyK ||
        key == LogicalKeyboardKey.mediaPlayPause) {
      _togglePlay(flash: true);
    } else if (key == LogicalKeyboardKey.pageDown ||
        key == LogicalKeyboardKey.keyN ||
        key == LogicalKeyboardKey.mediaTrackNext ||
        (shift && key == LogicalKeyboardKey.arrowRight)) {
      _next();
    } else if (key == LogicalKeyboardKey.pageUp ||
        key == LogicalKeyboardKey.keyP ||
        key == LogicalKeyboardKey.mediaTrackPrevious ||
        (shift && key == LogicalKeyboardKey.arrowLeft)) {
      _previous();
    } else if (key == LogicalKeyboardKey.home) {
      unawaited(_seekTo(Duration.zero));
    } else if (key == LogicalKeyboardKey.end && video != null) {
      unawaited(_seekTo(video.duration));
    } else if (key == LogicalKeyboardKey.keyM) {
      _toggleMute();
    } else if (key == LogicalKeyboardKey.bracketRight) {
      _stepRate(1);
    } else if (key == LogicalKeyboardKey.bracketLeft) {
      _stepRate(-1);
    } else if (key == LogicalKeyboardKey.backspace) {
      _setRate(1.0);
    } else if (ch == '+' ||
        key == LogicalKeyboardKey.equal ||
        key == LogicalKeyboardKey.numpadAdd) {
      _setZoom(_zoomScale * _zoomStep);
    } else if (ch == '-' ||
        key == LogicalKeyboardKey.minus ||
        key == LogicalKeyboardKey.numpadSubtract) {
      _setZoom(_zoomScale / _zoomStep);
    } else if (key == LogicalKeyboardKey.keyZ) {
      _setZoom(1.0);
    } else if (key == LogicalKeyboardKey.keyQ) {
      if (_hasPlaylist) _togglePanel(_Panel.playlist);
    } else if (key == LogicalKeyboardKey.keyS) {
      _setShuffle(!_playlist.shuffle);
    } else if (key == LogicalKeyboardKey.keyR) {
      _cycleRepeat();
    } else if (key == LogicalKeyboardKey.keyA) {
      _cycleAbLoop();
    } else if (key == LogicalKeyboardKey.keyC) {
      _cycleSubtitles();
    } else if (ch != null &&
        ch.length == 1 &&
        '0123456789'.contains(ch) &&
        video != null &&
        video.duration > Duration.zero) {
      final tenths = int.parse(ch);
      unawaited(_seekTo(video.duration * (tenths / 10)));
    } else {
      return KeyEventResult.ignored;
    }
    return KeyEventResult.handled;
  }

  @override
  void dispose() {
    _openSeq++;
    _hudHideTimer?.cancel();
    _statusTimer?.cancel();
    _osdTimer?.cancel();
    _rippleTimer?.cancel();
    _upNextTimer?.cancel();
    unawaited(_completedSub?.cancel());
    unawaited(_errorSub?.cancel());
    unawaited(_exitFullscreenIfNeeded());
    widget.app.removeListener(_onAppChanged);
    widget.app.autoLock.setPlaying(false);
    final video = _video;
    if (video != null) {
      video.removeListener(_onVideoChanged);
      video.positionNotifier.removeListener(_maybeAutoCaptureThumb);
      final boosted = _rateBeforeBoost;
      if (boosted != null) unawaited(video.setRate(boosted));
      if (video.loopFile) unawaited(video.setLoopFile(false));
      unawaited(video.stopOnLock());
    }
    _pausedThumbQueue?.resume();
    _pausedThumbQueue = null;
    _zoom.removeListener(_onZoomChanged);
    _zoom.dispose();
    _pageCtrl.dispose();
    _focusNode.dispose();
    super.dispose();
  }

  // ---------------------------------------------------------------- build

  Widget _buildVideoPage(
    FfiEntryInfo pageEntry,
    bool isActive,
    VideoController? vc,
  ) {
    final media = _thumbMedia;
    final Widget content;
    if (isActive && vc != null) {
      content = Listener(
        onPointerSignal: _onPointerSignal,
        child: InteractiveViewer(
          transformationController: _zoom,
          minScale: 1,
          maxScale: _maxZoom,
          panEnabled: _zoomed,
          // The wheel is handled in `_onPointerSignal` (volume, or zoom with
          // Ctrl); a near-infinite factor turns InteractiveViewer's own wheel
          // zoom into a no-op while pinch still zooms.
          scaleFactor: 1e12,
          onInteractionEnd: (_) {
            if (_zoomScale <= 1.01) _resetZoom();
          },
          child: SizedBox.expand(
            child: Video(
              key: _videoWidgetKey,
              controller: vc,
              fit: _fit.boxFit,
              aspectRatio: _aspect,
              filterQuality: _zoomed ? FilterQuality.medium : FilterQuality.low,
              // `NoVideoControls` is an untyped `null` constant in
              // media_kit_video; the cast gives it the analyzer-visible
              // type the parameter expects.
              controls: NoVideoControls as VideoControlsBuilder?,
            ),
          ),
        ),
      );
    } else {
      content = Stack(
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
                    style: TextStyle(color: PyxisPalette.of(context).muted),
                    textAlign: TextAlign.center,
                  ),
                ],
              ),
            ),
          ),
        ],
      );
    }
    return LayoutBuilder(
      builder: (context, constraints) {
        if (isActive) _viewport = constraints.biggest;
        return GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTapUp: (d) => _onTapVideo(d.kind),
          onDoubleTapDown: (d) {
            _doubleTapPos = d.localPosition;
            _doubleTapKind = d.kind;
          },
          onDoubleTap: _onDoubleTapVideo,
          onLongPressStart: (_) => _startBoost(),
          onLongPressEnd: (_) => _endBoost(),
          onLongPressCancel: _endBoost,
          child: ClipRect(child: content),
        );
      },
    );
  }

  Widget _playButtonIcon() => PyxisIcon(
    _ended ? 'refresh-cw' : (_playing ? 'pause' : 'play'),
    size: 20,
  );

  String get _playTooltip =>
      _ended ? 'Replay (K)' : (_playing ? 'Pause (K)' : 'Play (K)');

  Widget _buildTopBar(PyxisPalette p, FfiEntryInfo entry, bool wide) {
    final video = _video;
    final topPad = MediaQuery.paddingOf(context).top;
    return Container(
      decoration: const BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [Color(0xDD000000), Color(0x00000000)],
        ),
      ),
      padding: EdgeInsets.fromLTRB(8, topPad + 6, 8, 20),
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
                  entry.name,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                Text(
                  '${_hasPlaylist ? '${_currentIndex + 1} / ${_videos.length} · ' : ''}'
                  '${formatSize(entry.size.toInt())}'
                  '${video != null ? ' · In-memory stream' : ''}',
                  style: TextStyle(fontSize: 11, color: p.muted),
                ),
              ],
            ),
          ),
          if (video != null &&
              widget.disc == null &&
              !(widget.app.vaultInfo?.readOnly ?? false))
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
          if (!isPyxisOs && widget.onExportEntry != null)
            IconButton(
              icon: const PyxisIcon('folder-up', size: 19),
              tooltip: 'Export',
              onPressed: () => unawaited(widget.onExportEntry!(entry)),
            ),
          if (wide)
            IconButton(
              icon: const PyxisIcon('keyboard', size: 19),
              tooltip: 'Keyboard shortcuts (?)',
              onPressed: () => _togglePanel(_Panel.shortcuts),
            ),
        ],
      ),
    );
  }

  Widget _buildBottomBar(PyxisPalette p, {required bool wide}) {
    final video = _video;
    final dur = video?.duration ?? Duration.zero;
    final bottomPad = MediaQuery.paddingOf(context).bottom;
    Color? accentIf(bool on) => on ? p.accent : null;
    return Container(
      decoration: const BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.bottomCenter,
          end: Alignment.topCenter,
          colors: [Color(0xE6000000), Color(0x00000000)],
        ),
      ),
      padding: EdgeInsets.fromLTRB(12, 28, 12, bottomPad + 6),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 4),
            child: VideoSeekBar(
              position:
                  video?.positionNotifier ?? const _ZeroDurationListenable(),
              buffer: video?.bufferNotifier ?? const _ZeroDurationListenable(),
              duration: dur,
              enabled: video != null,
              loopA: video?.abLoopA,
              loopB: video?.abLoopB,
              onInteraction: () {
                _scrubbing = true;
                _showHudTemporarily();
              },
              onScrub: (d) => unawaited(video?.seek(d, fast: true)),
              onSeek: (d) {
                _scrubbing = false;
                unawaited(_seekTo(d));
              },
            ),
          ),
          Row(
            children: [
              if (wide) ...[
                if (_hasPlaylist)
                  ValueListenableBuilder<Duration>(
                    valueListenable:
                        video?.positionNotifier ??
                        const _ZeroDurationListenable(),
                    builder: (_, pos, _) {
                      final canPrev =
                          _playlist.previousIndex != null ||
                          pos.inSeconds >= 3 ||
                          (video?.position.inSeconds ?? 0) >= 3;
                      return IconButton(
                        icon: const PyxisIcon('skip-back', size: 18),
                        tooltip: 'Previous video (P)',
                        onPressed: canPrev ? _previous : null,
                      );
                    },
                  ),
                IconButton(
                  icon: _playButtonIcon(),
                  tooltip: _playTooltip,
                  onPressed: video == null ? null : _togglePlay,
                ),
                if (_hasPlaylist)
                  IconButton(
                    icon: const PyxisIcon('skip-forward', size: 18),
                    tooltip: 'Next video (N)',
                    onPressed: _playlist.nextIndex == null ? null : _next,
                  ),
              ],
              IconButton(
                icon: PyxisIcon(_volumeIcon, size: 19),
                tooltip: _muted ? 'Unmute (M)' : 'Mute (M)',
                onPressed: _toggleMute,
              ),
              if (wide)
                SizedBox(
                  width: 96,
                  child: SliderTheme(
                    data: SliderTheme.of(context).copyWith(
                      trackHeight: 3,
                      thumbShape: const RoundSliderThumbShape(
                        enabledThumbRadius: 6,
                      ),
                      overlayShape: const RoundSliderOverlayShape(
                        overlayRadius: 12,
                      ),
                    ),
                    child: Slider(
                      value: _muted ? 0 : _volume,
                      max: 100,
                      onChanged: (v) {
                        _showHudTemporarily();
                        _setVolume(v);
                      },
                    ),
                  ),
                ),
              const SizedBox(width: 6),
              GestureDetector(
                onTap: () => setState(() => _showRemaining = !_showRemaining),
                child: ValueListenableBuilder<Duration>(
                  valueListenable:
                      video?.positionNotifier ??
                      const _ZeroDurationListenable(),
                  builder: (context, pos, _) => Text(
                    '${_showRemaining && dur > Duration.zero ? '−${formatDuration(dur - pos)}' : formatDuration(pos)}'
                    ' / ${formatDuration(dur)}',
                    style: TextStyle(
                      fontSize: 12,
                      color: p.muted,
                      fontFeatures: const [FontFeature.tabularFigures()],
                    ),
                  ),
                ),
              ),
              const Spacer(),
              if (wide || (_rate - 1.0).abs() > 0.001)
                TextButton(
                  onPressed: () => _togglePanel(_Panel.settings),
                  style: TextButton.styleFrom(
                    foregroundColor: accentIf((_rate - 1.0).abs() > 0.001),
                    minimumSize: const Size(44, 36),
                    padding: const EdgeInsets.symmetric(horizontal: 8),
                  ),
                  child: Tooltip(
                    message: 'Playback speed ([ / ])',
                    child: Text(formatRate(_rate)),
                  ),
                ),
              if (wide && _hasPlaylist) ...[
                IconButton(
                  icon: PyxisIcon(
                    repeatIcon(_playlist.repeat),
                    size: 18,
                    color: accentIf(_playlist.repeat != VideoRepeatMode.off),
                  ),
                  tooltip: '${repeatLabel(_playlist.repeat)} (R)',
                  onPressed: _cycleRepeat,
                ),
                IconButton(
                  icon: PyxisIcon(
                    'shuffle',
                    size: 18,
                    color: accentIf(_playlist.shuffle),
                  ),
                  tooltip: _playlist.shuffle
                      ? 'Shuffle on (S)'
                      : 'Shuffle off (S)',
                  onPressed: () => _setShuffle(!_playlist.shuffle),
                ),
              ],
              if (_hasPlaylist)
                IconButton(
                  icon: PyxisIcon(
                    'list-video',
                    size: 19,
                    color: accentIf(_panel == _Panel.playlist),
                  ),
                  tooltip: 'Playlist (Q)',
                  onPressed: () => _togglePanel(_Panel.playlist),
                ),
              IconButton(
                icon: PyxisIcon(
                  'sliders-horizontal',
                  size: 18,
                  color: accentIf(_panel == _Panel.settings),
                ),
                tooltip: 'Settings',
                onPressed: () => _togglePanel(_Panel.settings),
              ),
              IconButton(
                icon: PyxisIcon(
                  _isFullscreen ? 'minimize' : 'maximize',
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
    );
  }

  /// Touch-sized transport in the middle of the picture on narrow screens;
  /// on wide screens only the big play button while paused.
  Widget _buildCenterControls({required bool wide}) {
    final video = _video;
    final play = VideoRoundButton(
      icon: _ended ? 'refresh-cw' : (_playing ? 'pause' : 'play'),
      tooltip: _playTooltip,
      size: 68,
      iconSize: 30,
      onPressed: video == null ? null : _togglePlay,
    );
    if (wide) {
      return _playing && !_ended ? const SizedBox.shrink() : play;
    }
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        if (_hasPlaylist)
          ValueListenableBuilder<Duration>(
            valueListenable:
                video?.positionNotifier ?? const _ZeroDurationListenable(),
            builder: (_, pos, _) {
              final canPrev =
                  _playlist.previousIndex != null ||
                  pos.inSeconds >= 3 ||
                  (video?.position.inSeconds ?? 0) >= 3;
              return VideoRoundButton(
                icon: 'skip-back',
                tooltip: 'Previous video (P)',
                size: 44,
                iconSize: 18,
                onPressed: canPrev ? _previous : null,
              );
            },
          ),
        const SizedBox(width: 14),
        VideoRoundButton(
          icon: 'rotate-ccw',
          tooltip: 'Back 10 s (J)',
          size: 48,
          iconSize: 20,
          onPressed: video == null ? null : () => unawaited(_seekBy(-_jump)),
        ),
        const SizedBox(width: 18),
        play,
        const SizedBox(width: 18),
        VideoRoundButton(
          icon: 'rotate-cw',
          tooltip: 'Forward 10 s (L)',
          size: 48,
          iconSize: 20,
          onPressed: video == null ? null : () => unawaited(_seekBy(_jump)),
        ),
        const SizedBox(width: 14),
        if (_hasPlaylist)
          VideoRoundButton(
            icon: 'skip-forward',
            tooltip: 'Next video (N)',
            size: 44,
            iconSize: 18,
            onPressed: _playlist.nextIndex == null ? null : _next,
          ),
      ],
    );
  }

  Widget _buildPanel(PyxisPalette p) {
    final video = _video;
    return switch (_panel) {
      _Panel.none => const SizedBox.shrink(),
      _Panel.shortcuts => VideoShortcutsPanel(onClose: _closePanel),
      _Panel.playlist => VideoPlaylistPanel(
        videos: _videos,
        playlist: _playlist,
        media: _thumbMedia,
        thumbVersion: widget.app.thumbVersion,
        onSelect: (i) {
          _goToIndex(i);
          setState(() {});
        },
        onToggleShuffle: () => _setShuffle(!_playlist.shuffle),
        onCycleRepeat: _cycleRepeat,
        onClose: _closePanel,
      ),
      _Panel.settings => VideoSettingsPanel(
        onClose: _closePanel,
        rate: _rate,
        onRate: _setRate,
        fit: _fit,
        onFit: (f) => setState(() => _fit = f),
        aspect: _aspect,
        onAspect: (a) => setState(() => _aspect = a),
        rotation: video?.rotation ?? 0,
        onRotate: _rotate,
        zoom: _zoomScale,
        onZoomIn: () => _setZoom(_zoomScale * _zoomStep),
        onZoomOut: () => _setZoom(_zoomScale / _zoomStep),
        onZoomReset: () => _setZoom(1.0),
        audioTracks: video == null ? const [] : _audioChoices(video),
        audioTrackId: video?.audioTrackId ?? 'auto',
        onAudioTrack: (id) => unawaited(video?.selectAudioTrack(id)),
        subtitleTracks: video == null ? const [] : _subtitleChoices(video),
        subtitleTrackId: video?.subtitleTrackId ?? 'no',
        onSubtitleTrack: (id) => unawaited(video?.selectSubtitleTrack(id)),
        loopA: video?.abLoopA,
        loopB: video?.abLoopB,
        onLoop: _cycleAbLoop,
        autoplay: _autoplayNext,
        onAutoplay: (on) => setState(() => _autoplayNext = on),
        repeat: _playlist.repeat,
        onRepeat: _setRepeat,
        shuffle: _playlist.shuffle,
        onShuffle: _setShuffle,
        hasPlaylist: _hasPlaylist,
        info: [
          if (video?.videoWidth != null && video?.videoHeight != null)
            ('Resolution', '${video!.videoWidth} × ${video.videoHeight}'),
          ('File size', formatSize(_currentEntry.size.toInt())),
          if (video != null)
            ('Stream', 'In memory (pyxis://)'),
        ],
      ),
    };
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
    final size = MediaQuery.sizeOf(context);
    final wide = size.width >= 640;
    final topPad = MediaQuery.paddingOf(context).top;
    final bottomPad = MediaQuery.paddingOf(context).bottom;
    final hideCursor = !_hudVisible && _playing && _panel == _Panel.none;
    final upNext = _upNextIndex;
    final panelWidth = (size.width * 0.92).clamp(0.0, 380.0);

    return PyxisMediaDarkTheme(
      app: widget.app,
      child: PopScope(
        canPop: !_isFullscreen && _panel == _Panel.none,
        onPopInvokedWithResult: (didPop, _) {
          if (didPop) return;
          if (_panel != _Panel.none) {
            _closePanel();
          } else if (_isFullscreen) {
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
              cursor: hideCursor ? SystemMouseCursors.none : MouseCursor.defer,
              onHover: (_) => _showHudTemporarily(),
              child: Stack(
                children: [
                  Positioned.fill(
                    child: PageView.builder(
                      controller: _pageCtrl,
                      physics: _zoomed
                          ? const NeverScrollableScrollPhysics()
                          : const BouncingScrollPhysics(),
                      itemCount: _videos.length,
                      onPageChanged: _onPageChanged,
                      itemBuilder: (context, index) => _buildVideoPage(
                        _videos[index],
                        index == _currentIndex,
                        vc,
                      ),
                    ),
                  ),

                  if (_rippleSide != 0)
                    Positioned.fill(
                      child: VideoSeekRipple(
                        forward: _rippleSide > 0,
                        seconds: _rippleSeconds,
                      ),
                    ),

                  if (video != null && video.isBuffering && !_ended)
                    const Center(
                      child: IgnorePointer(
                        child: SizedBox(
                          width: 44,
                          height: 44,
                          child: CircularProgressIndicator(strokeWidth: 3),
                        ),
                      ),
                    ),

                  if (_flashIcon != null)
                    Center(
                      child: VideoFlashIcon(
                        key: ValueKey(_flashKey),
                        icon: _flashIcon!,
                      ),
                    ),

                  if (upNext == null)
                    Center(
                      child: VideoHudFade(
                        visible: _hudVisible && _panel == _Panel.none,
                        reducedMotion: _reducedMotion,
                        child: _buildCenterControls(wide: wide),
                      ),
                    ),

                  Positioned(
                    top: 0,
                    left: 0,
                    right: 0,
                    child: VideoHudFade(
                      visible: _hudVisible,
                      offset: const Offset(0, -0.25),
                      reducedMotion: _reducedMotion,
                      child: _buildTopBar(p, entry, wide),
                    ),
                  ),

                  if (_osdText != null)
                    Positioned(
                      top: topPad + 72,
                      left: 0,
                      right: 0,
                      child: Center(
                        child: VideoOsdPill(text: _osdText!, icon: _osdIcon),
                      ),
                    ),

                  if (_problemNote != null ||
                      video?.errorMessage != null ||
                      _statusMessage != null)
                    Positioned(
                      top: topPad + (_osdText != null ? 116 : 64),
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
                              padding: EdgeInsets.fromLTRB(
                                14,
                                _statusAction == null ? 8 : 2,
                                _statusAction == null ? 14 : 4,
                                _statusAction == null ? 8 : 2,
                              ),
                              decoration: BoxDecoration(
                                color: p.panel2.withValues(alpha: 0.94),
                                borderRadius: BorderRadius.circular(20),
                                border: Border.all(color: p.line),
                              ),
                              child: Row(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  Text(
                                    _statusMessage!,
                                    style: const TextStyle(fontSize: 13),
                                  ),
                                  if (_statusAction != null)
                                    TextButton(
                                      onPressed: () {
                                        _statusAction!();
                                        _statusTimer?.cancel();
                                        setState(() => _statusMessage = null);
                                      },
                                      child: Text(_statusActionLabel ?? 'OK'),
                                    ),
                                ],
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),

                  Positioned(
                    bottom: 0,
                    left: 0,
                    right: 0,
                    child: VideoHudFade(
                      visible: _hudVisible,
                      offset: const Offset(0, 0.25),
                      reducedMotion: _reducedMotion,
                      child: _buildBottomBar(p, wide: wide),
                    ),
                  ),

                  if (upNext != null)
                    Positioned(
                      right: 16,
                      bottom: bottomPad + 112,
                      child: VideoUpNextCard(
                        entry: _videos[upNext],
                        media: _thumbMedia,
                        thumbVersion: widget.app.thumbVersion(
                          _videos[upNext].id,
                        ),
                        secondsLeft: _upNextLeft,
                        totalSeconds: _upNextSeconds,
                        onPlayNow: _playUpNext,
                        onCancel: () => _cancelUpNext(markEnded: true),
                      ),
                    ),

                  if (_panel != _Panel.none)
                    Positioned.fill(
                      child: GestureDetector(
                        behavior: HitTestBehavior.opaque,
                        onTap: _closePanel,
                        child: const ColoredBox(color: Color(0x33000000)),
                      ),
                    ),
                  Positioned(
                    top: 0,
                    bottom: 0,
                    right: 0,
                    width: panelWidth,
                    child: AnimatedSwitcher(
                      duration: Duration(
                        milliseconds: _reducedMotion ? 0 : 220,
                      ),
                      switchInCurve: Curves.easeOutCubic,
                      switchOutCurve: Curves.easeInCubic,
                      transitionBuilder: (child, anim) => SlideTransition(
                        position: Tween(
                          begin: const Offset(1, 0),
                          end: Offset.zero,
                        ).animate(anim),
                        child: child,
                      ),
                      child: KeyedSubtree(
                        key: ValueKey(_panel),
                        child: _buildPanel(p),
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
