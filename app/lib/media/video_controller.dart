import 'dart:async';
import 'dart:io' show Platform;

import 'package:flutter/foundation.dart';
import 'package:media_kit/media_kit.dart';
import 'package:media_kit_video/media_kit_video.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/media/libmpv_library.dart';
import 'package:pyxis/platform/pyxis_os.dart';

/// Encrypted video playback controller backed by `media_kit` (`libmpv`).
///
/// Primary mode (Step 3b hardening): registers Rust's `mpv_stream_cb_add_ro`
/// custom `pyxis://` protocol directly on the `libmpv` handle so decrypted
/// chunks stream strictly in memory from `pyxis-core` with zero sockets and
/// zero temporary files.
///
/// Fallback mode (Step 3a parity): if custom stream registration is unavailable
/// on a host, falls back to the token-gated `127.0.0.1` loopback stream.
class PyxisVideoController extends ChangeNotifier {
  PyxisVideoController({
    required this.handle,
    this.onPlaybackActivity,
  });

  final PyxisHandle handle;
  final VoidCallback? onPlaybackActivity;

  Player? _player;
  VideoController? _videoController;
  Future<void>? _initFuture;
  Future<void> _opChain = Future<void>.value();
  int _opGen = 0;
  bool _streamProtocolAttached = false;
  bool _disposed = false;
  String? _activeEntryId;
  String? _pendingDemuxerFormat;
  bool _pendingDeinterlace = false;
  String? _errorMessage;
  bool _isPlaying = false;
  bool _hasPlaybackProgress = false;
  bool _isBuffering = false;
  bool _pastRestartThreshold = false;
  Duration _position = Duration.zero;
  Duration _duration = Duration.zero;
  DateTime _lastActivityPing = DateTime.fromMillisecondsSinceEpoch(0);

  // Playback preferences that outlive a single file (and a single player
  // screen) for the rest of the unlocked session. None of them is written to
  // disk.
  double _rate = 1.0;
  double _volume = 100.0;
  bool _muted = false;
  bool _loopFile = false;

  // Per-file state, reset on every open.
  int _rotation = 0;
  Duration? _abLoopA;
  Duration? _abLoopB;
  Duration? _pendingStart;
  List<AudioTrack> _audioTracks = const [];
  List<SubtitleTrack> _subtitleTracks = const [];
  String _audioTrackId = 'auto';
  String _subtitleTrackId = 'auto';
  int? _videoWidth;
  int? _videoHeight;

  /// Where the user left each video this session, so reopening one picks up
  /// where they stopped. RAM only, and wiped on Lock
  /// (`stopOnLock(forgetResumePoints: true)`).
  final Map<String, Duration> _resumePoints = {};

  /// Shortest watch time worth resuming, and how close to the end a video
  /// counts as finished (and so restarts from the beginning).
  static const Duration minResumePosition = Duration(seconds: 10);
  static const Duration finishedTail = Duration(seconds: 10);

  /// Dedicated high-frequency notifier for playback position so progress bars
  /// can repaint without rebuilding the entire `VideoPlayerScreen` 60×/sec.
  final ValueNotifier<Duration> positionNotifier = ValueNotifier<Duration>(
    Duration.zero,
  );

  /// Buffered (demuxed-ahead) position, for the seek bar's buffer track.
  final ValueNotifier<Duration> bufferNotifier = ValueNotifier<Duration>(
    Duration.zero,
  );

  final StreamController<void> _completedCtrl =
      StreamController<void>.broadcast();
  final StreamController<String> _errorCtrl =
      StreamController<String>.broadcast();

  final List<StreamSubscription<dynamic>> _subs = [];

  /// Fires each time the current file plays to its end (never while
  /// repeat-one is looping it, see [setLoopFile]).
  Stream<void> get completed => _completedCtrl.stream;

  /// Fires when libmpv reports a non-transient playback error so the screen
  /// can re-query Rust-side `videoProblem` diagnostics asynchronously.
  Stream<String> get errors => _errorCtrl.stream;

  VideoController? get videoController => _videoController;
  Player? get player => _player;
  String? get activeEntryId => _activeEntryId;
  String? get errorMessage => _errorMessage;
  bool get isPlaying => _isPlaying;
  bool get usesInMemoryStream => _streamProtocolAttached;
  Duration get position => _position;
  Duration get duration => _duration;
  bool get isBuffering => _isBuffering;
  double get rate => _rate;
  double get volume => _volume;
  bool get muted => _muted;
  bool get loopFile => _loopFile;
  int get rotation => _rotation;
  Duration? get abLoopA => _abLoopA;
  Duration? get abLoopB => _abLoopB;
  List<AudioTrack> get audioTracks => _audioTracks;
  List<SubtitleTrack> get subtitleTracks => _subtitleTracks;
  String get audioTrackId => _audioTrackId;
  String get subtitleTrackId => _subtitleTrackId;
  int? get videoWidth => _videoWidth;
  int? get videoHeight => _videoHeight;

  /// Saved position to resume [entryId] from, if the user stopped partway
  /// through it earlier this session.
  Duration? resumePointFor(String entryId) => _resumePoints[entryId];

  /// Ensures `media_kit` is initialized and the `pyxis://` custom stream
  /// callback is registered on this player's `libmpv` instance.
  ///
  /// Single-flight: concurrent callers await the same initialization future so
  /// rapid taps or swipes never observe a half-initialized `libmpv` handle.
  Future<void> ensureReady() {
    if (_disposed) return Future<void>.value();
    return _initFuture ??= _initialize().catchError((Object err, StackTrace st) {
      if (!_disposed) {
        _initFuture = null;
      }
      Error.throwWithStackTrace(err, st);
    });
  }

  Future<void> _initialize() async {
    if (_disposed) return;

    final player = Player(
      configuration: const PlayerConfiguration(
        // Never write watch-later or shader cache files to disk, and narrow
        // media_kit's broad default protocol whitelist down to loopback HTTP
        // fallback only (primary playback streams in RAM via `pyxis://`).
        osc: false,
        protocolWhitelist: ['http', 'tcp'],
      ),
    );
    _player = player;

    _subs.add(
      player.stream.playing.listen((playing) {
        if (_disposed) return;
        _isPlaying = playing;
        if (playing) onPlaybackActivity?.call();
        notifyListeners();
      }),
    );
    _subs.add(
      player.stream.position.listen((pos) {
        if (_disposed) return;
        _position = pos;
        positionNotifier.value = pos;
        var shouldNotify = false;
        final past = pos.inSeconds >= 3;
        if (past != _pastRestartThreshold) {
          _pastRestartThreshold = past;
          shouldNotify = true;
        }
        if (_isPlaying) {
          final now = DateTime.now();
          if (now.difference(_lastActivityPing) >= const Duration(seconds: 5)) {
            _lastActivityPing = now;
            onPlaybackActivity?.call();
          }
          if (pos > Duration.zero) {
            _hasPlaybackProgress = true;
            // Clear transient decoder-fallback errors (e.g. Android MediaCodec
            // rejecting a legacy AVI codec before software lavc succeeds).
            if (_errorMessage != null) {
              _errorMessage = null;
              shouldNotify = true;
            }
          }
        }
        if (shouldNotify) {
          notifyListeners();
        }
      }),
    );
    _subs.add(
      player.stream.duration.listen((dur) {
        if (_disposed) return;
        _duration = dur;
        notifyListeners();
      }),
    );
    _subs.add(
      player.stream.buffering.listen((buffering) {
        if (_disposed || buffering == _isBuffering) return;
        _isBuffering = buffering;
        notifyListeners();
      }),
    );
    _subs.add(
      player.stream.buffer.listen((buffer) {
        if (_disposed) return;
        bufferNotifier.value = buffer;
      }),
    );
    _subs.add(
      player.stream.completed.listen((done) {
        if (_disposed || !done) return;
        _rememberResumePoint();
        _completedCtrl.add(null);
      }),
    );
    _subs.add(
      player.stream.tracks.listen((tracks) {
        if (_disposed) return;
        _audioTracks = [
          for (final t in tracks.audio)
            if (isSelectableTrackId(t.id) && !t.uri) t,
        ];
        _subtitleTracks = [
          for (final t in tracks.subtitle)
            if (isSelectableTrackId(t.id) && !t.uri && !t.data) t,
        ];
        notifyListeners();
      }),
    );
    _subs.add(
      player.stream.track.listen((track) {
        if (_disposed) return;
        _audioTrackId = track.audio.id;
        _subtitleTrackId = track.subtitle.id;
        notifyListeners();
      }),
    );
    _subs.add(
      player.stream.width.listen((w) {
        if (_disposed || w == _videoWidth) return;
        _videoWidth = w;
        notifyListeners();
      }),
    );
    _subs.add(
      player.stream.height.listen((h) {
        if (_disposed || h == _videoHeight) return;
        _videoHeight = h;
        notifyListeners();
      }),
    );
    _subs.add(
      player.stream.error.listen((err) {
        if (_disposed || err.isEmpty) return;
        // Ignore non-fatal codec fallback/probe logs once frames are actively
        // advancing so legacy AVI playback isn't obscured by a stale banner.
        if (_hasPlaybackProgress &&
            _isPlaying &&
            isTransientDecoderError(err)) {
          return;
        }
        _errorMessage = err;
        _errorCtrl.add(err);
        notifyListeners();
      }),
    );

    // Configure libmpv hardening properties and register `pyxis://` BEFORE
    // creating `VideoController` so `media_kit_video`'s Linux render/texture
    // thread never races property mutations or protocol registration.
    await _tryAttachMpvStream(player);
    if (_disposed) return;

    _videoController = VideoController(player);
    if (!_disposed) {
      notifyListeners();
    }
  }

  /// Runs [action] strictly serialized after any previous open/stop operation
  /// so `libmpv` never receives interleaved `stop`/`pause`/`add`/`jump` calls.
  Future<void> _enqueue(Future<void> Function() action) {
    final next = _opChain.then((_) async {
      try {
        await action();
      } catch (e) {
        if (!_disposed) {
          rethrow;
        }
      }
    });
    _opChain = next.catchError((_) {});
    return next;
  }

  Future<void> _tryAttachMpvStream(Player player) async {
    try {
      final platform = player.platform;
      if (platform == null) return;
      final mpvHandleAddr = await platform.handle;
      if (mpvHandleAddr == 0) return;

      // Harden libmpv after media_kit's initialization: disable disk caching
      // (media_kit enables `cache-on-disk` on Android by default), watch-later
      // files, shader caches, and external scripts so decrypted media stays
      // strictly in RAM.
      if (platform is NativePlayer) {
        for (final entry in const <String, String>{
          'cache-on-disk': 'no',
          'save-position-on-quit': 'no',
          'write-filename-in-watch-later-config': 'no',
          'gpu-shader-cache': 'no',
          'ytdl': 'no',
          'load-scripts': 'no',
          'load-unsafe-playlists': 'no',
          // mpv calls web links in a playlist safe, and finds playlists by
          // their content. This is the option that keeps it from following
          // them, and FFmpeg from opening anything besides the file itself.
          'access-references': 'no',
          'sub-auto': 'no',
          'audio-file-auto': 'no',
          // Strip media_kit's default `allowed_extensions=ALL` and wide lavf
          // protocol whitelist so crafted containers cannot probe playlists
          // or dereference external files/URLs. Brackets quote the comma inside
          // mpv's key=value list syntax.
          'demuxer-lavf-o': 'protocol_whitelist=[http,tcp]',
          'demuxer-max-bytes': '33554432',
          'demuxer-max-back-bytes': '16777216',
        }.entries) {
          await platform.setProperty(
            entry.key,
            entry.value,
            waitForInitialization: false,
          );
        }
        // Otherwise mpv holds each picture back until it is due, and on Linux
        // it does so on the thread that draws the app: 15 to 30 frames a
        // second instead of 60. media_kit_video set this itself before 2.0.
        if (Platform.isLinux) {
          await platform.setProperty(
            'video-timing-offset',
            '0',
            waitForInitialization: false,
          );
        }

        // Pin `demuxer-lavf-format` strictly per-file via `file-local-options/`
        // inside libmpv's `on_load` hook so global auto-probing is never
        // mutated (setting global `demuxer-lavf-format` to `""` in libmpv 0.36
        // causes `Unknown lavf format` on MP4/MKV/WebM).
        platform.onLoadHooks.add(() async {
          if (_disposed) return;
          final fmt = _pendingDemuxerFormat;
          if (fmt != null && fmt.isNotEmpty) {
            await platform.setProperty(
              'file-local-options/demuxer-lavf-format',
              fmt,
              waitForInitialization: false,
            );
          }
          // DVD video is often interlaced, which shows as combed edges.
          // `auto` only touches frames marked so. Linux only: the libmpv
          // builds for Android and Windows ship no deinterlacing filter.
          if (_pendingDeinterlace) {
            await platform.setProperty(
              'file-local-options/deinterlace',
              'auto',
              waitForInitialization: false,
            );
            // libmpv before 0.38, which the AppImage has, knows only yes and
            // no, and `yes` also changes pictures that are fine. There the
            // filter that `auto` uses is named instead. It needs the pictures
            // in RAM; DVD video is small enough to decode without the GPU.
            final mode = await platform.getProperty(
              'file-local-options/deinterlace',
              waitForInitialization: false,
            );
            if (mode != 'auto') {
              for (final (name, value) in const [
                ('hwdec', 'no'),
                ('vf', 'bwdif=deint=interlaced'),
              ]) {
                await platform.setProperty(
                  'file-local-options/$name',
                  value,
                  waitForInitialization: false,
                );
              }
            }
          }
          // Resume point, as a file-local `start` so mpv opens straight at it
          // instead of decoding from 0 and visibly jumping.
          final start = _pendingStart;
          _pendingStart = null;
          if (start != null && start > Duration.zero) {
            await platform.setProperty(
              'file-local-options/start',
              mpvSeconds(start),
              waitForInitialization: false,
            );
          }
        });
      }

      final addRoAddr = _resolveMpvStreamCbAddRo();
      if (addRoAddr == 0) return;

      handle.attachMpvStreamProtocol(
        mpvHandleAddr: BigInt.from(mpvHandleAddr),
        addRoFnAddr: BigInt.from(addRoAddr),
      );
      _streamProtocolAttached = true;
    } catch (_) {
      _streamProtocolAttached = false;
    }
  }

  static int _resolveMpvStreamCbAddRo() =>
      LibmpvLibrary.streamCbAddRoAddress();

  /// Builds the loopback fallback URL (video and audio) matching `loopback.rs`'s
  /// `/v/<token>/video/<id>` route, handling trailing slashes cleanly.
  ///
  /// Forbidden on pyxisOS (`LAW-05.4`): throws [StateError] if called there.
  static String buildFallbackVideoUri(String base, String entryId) {
    if (isPyxisOs) {
      throw StateError('Loopback video playback is disabled on pyxisOS.');
    }
    final trimmed = base.endsWith('/')
        ? base.substring(0, base.length - 1)
        : base;
    if (trimmed.endsWith('/video')) {
      return '$trimmed/$entryId';
    }
    return '$trimmed/video/$entryId';
  }

  /// Resolves the playback URI for [entryId].
  ///
  /// When [streamProtocolAttached] is true, always uses the in-memory
  /// `pyxis://` stream. Otherwise on pyxisOS (`LAW-05.4`), fails closed by
  /// returning `null` without calling [fetchLoopbackBase]. On desktop/Android,
  /// falls back to the token-gated loopback server.
  @visibleForTesting
  static Future<String?> resolvePlaybackUri({
    required String entryId,
    required bool streamProtocolAttached,
    required Future<String?> Function() fetchLoopbackBase,
  }) async {
    if (streamProtocolAttached) {
      return 'pyxis://$entryId';
    }
    if (isPyxisOs) {
      return null;
    }
    final base = await fetchLoopbackBase();
    if (base == null || base.isEmpty) {
      return null;
    }
    return buildFallbackVideoUri(base, entryId);
  }

  /// The URI of a video inside the open disc image, or `null` without the
  /// in-memory stream: disc videos have no loopback fallback.
  @visibleForTesting
  static String? resolveDiscUri(
    String discPath, {
    required bool streamProtocolAttached,
  }) => streamProtocolAttached ? 'pyxis://disc/$discPath' : null;

  static String _extension(String? fileName) =>
      fileName?.split('.').last.toLowerCase() ?? '';

  /// Returns the explicit per-file `demuxer-lavf-format` value to pin for
  /// [fileName], or `null` to let libmpv auto-probe standard containers.
  /// Mirrors `video::forced_demuxer` in `pyxis-service`.
  @visibleForTesting
  static String? demuxerFormatForName(String? fileName) =>
      switch (_extension(fileName)) {
        'avi' => 'avi',
        'vob' || 'vro' => 'mpeg',
        'm2ts' || 'mts' => 'mpegts',
        'wmv' || 'asf' => 'asf',
        _ => null,
      };

  /// MPEG-2 formats that are commonly interlaced.
  @visibleForTesting
  static bool isDvdVideoName(String? fileName) => const {
    'vob',
    'vro',
    'mpg',
    'mpeg',
    'm2v',
  }.contains(_extension(fileName));

  /// Track ids the user can pick: mpv's `auto`/`no` pseudo-tracks are offered
  /// separately (as "Auto" and "Off").
  @visibleForTesting
  static bool isSelectableTrackId(String id) => id != 'auto' && id != 'no';

  /// Formats [d] as the decimal seconds mpv's time properties expect.
  @visibleForTesting
  static String mpvSeconds(Duration d) =>
      (d.inMicroseconds / Duration.microsecondsPerSecond).toStringAsFixed(3);

  /// Decides what to remember for a video the user is leaving at [position]
  /// of [duration]: the position to resume from, or `null` to forget it
  /// (barely started, or watched to the end).
  @visibleForTesting
  static Duration? resumePointToKeep(Duration position, Duration duration) {
    if (position < minResumePosition) return null;
    if (duration > Duration.zero && duration - position <= finishedTail) {
      return null;
    }
    return position;
  }

  /// Returns true when [message] is a libmpv codec probe/fallback log line
  /// (e.g. hardware MediaCodec rejecting a legacy AVI codec before software
  /// decoding takes over).
  @visibleForTesting
  static bool isTransientDecoderError(String message) {
    final lower = message.toLowerCase();
    return lower.contains('codec');
  }

  /// Opens and plays vault video [entryId].
  ///
  /// Serialized and generation-coalesced: if the user taps or swipes rapidly
  /// through videos, superseded opens bail out immediately instead of racing
  /// `stop`/`pause`/`add`/`jump` on the shared `libmpv` handle.
  ///
  /// [startAt] opens the file at that position (used to resume).
  ///
  /// With [discPath] (`<disc token>/<item>`), plays a video inside the open
  /// disc image instead; [entryId] is then only the key its resume point is
  /// kept under.
  Future<void> openEntry(
    String entryId, {
    String? fileName,
    bool autoPlay = true,
    Duration? startAt,
    String? discPath,
  }) {
    if (_disposed) return Future<void>.value();
    final gen = ++_opGen;
    _rememberResumePoint();
    _errorMessage = null;
    _hasPlaybackProgress = false;
    _activeEntryId = entryId;
    _resetPerFileState();
    notifyListeners();

    return _enqueue(() async {
      if (_disposed || gen != _opGen) return;
      await ensureReady();
      if (_disposed || gen != _opGen || _player == null) return;

      _pendingDemuxerFormat = demuxerFormatForName(fileName);
      _pendingDeinterlace = Platform.isLinux && isDvdVideoName(fileName);
      _pendingStart = startAt;

      final uri = discPath != null
          ? resolveDiscUri(
              discPath,
              streamProtocolAttached: _streamProtocolAttached,
            )
          : await resolvePlaybackUri(
              entryId: entryId,
              streamProtocolAttached: _streamProtocolAttached,
              fetchLoopbackBase: handle.videoSource,
            );
      if (_disposed || gen != _opGen) return;
      if (uri == null) {
        _errorMessage = isPyxisOs
            ? 'In-memory video playback (pyxis://) is unavailable on pyxisOS.'
            : 'Video playback source is unavailable.';
        notifyListeners();
        return;
      }

      // Load directly via `stop` + `pause` + `add` (`loadfile`) + `jump(0)`
      // rather than `player.open`, because media_kit's `open()` writes a
      // temporary playlist file and invokes `loadlist`, which both touches disk
      // AND causes libmpv to reject custom `mpv_stream_cb_add_ro` (`pyxis://`)
      // URLs with `--load-unsafe-playlists`. `p.add()` appends without
      // selecting index 0 after `p.stop()`, so `jump(0)` / `playlist-pos=0` is
      // required to actually start loading the track.
      final p = _player;
      if (p == null || _disposed || gen != _opGen) return;
      await p.stop();
      if (_disposed || gen != _opGen) return;
      // `video-rotate` and the A-B loop are global mpv properties: clear them
      // so one video's rotation or loop never carries over to the next.
      await _setMpv('video-rotate', '0');
      await _setMpv('ab-loop-a', 'no');
      await _setMpv('ab-loop-b', 'no');
      if (_disposed || gen != _opGen) return;
      await p.pause();
      if (_disposed || gen != _opGen) return;
      await p.add(Media(uri));
      if (_disposed || gen != _opGen) return;
      if (autoPlay) {
        await p.jump(0);
      } else if (p.platform is NativePlayer) {
        await (p.platform as NativePlayer).setProperty('playlist-pos', '0');
      } else {
        await p.jump(0);
        if (!_disposed && gen == _opGen) {
          await p.pause();
        }
      }
    });
  }

  Future<void> playOrPause() async {
    if (_disposed) return;
    try {
      await _player?.playOrPause();
    } catch (_) {}
  }

  Future<void> play() async {
    if (_disposed) return;
    await _guard('play', () async => _player?.play());
  }

  Future<void> pause() async {
    if (_disposed) return;
    await _guard('pause', () async => _player?.pause());
  }

  /// Seeks to [position]. [fast] snaps to the nearest keyframe, which is what
  /// scrubbing wants: each step lands in a few milliseconds instead of
  /// decoding forward to the exact frame. The final seek on release is exact.
  Future<void> seek(Duration position, {bool fast = false}) async {
    if (_disposed) return;
    final platform = _player?.platform;
    if (fast && platform is NativePlayer) {
      await _guard(
        'seek',
        () => platform.command([
          'seek',
          mpvSeconds(position),
          'absolute+keyframes',
        ]),
      );
      return;
    }
    try {
      await _player?.seek(position);
    } catch (_) {}
  }

  Future<void> setVolume(double volume) async {
    if (_disposed) return;
    _volume = volume.clamp(0.0, 100.0);
    notifyListeners();
    try {
      await _player?.setVolume(_volume);
    } catch (_) {}
  }

  /// Mutes through mpv's `mute` property so the volume level is kept.
  Future<void> setMuted(bool muted) async {
    if (_disposed) return;
    _muted = muted;
    notifyListeners();
    await _setMpv('mute', muted ? 'yes' : 'no');
  }

  /// Playback speed; mpv keeps the audio pitch (`audio-pitch-correction`).
  Future<void> setRate(double rate) async {
    if (_disposed || rate <= 0) return;
    _rate = rate.clamp(minRate, maxRate);
    notifyListeners();
    await _guard('setRate', () async => _player?.setRate(_rate));
  }

  static const double minRate = 0.25;
  static const double maxRate = 4.0;

  /// Repeat-one: mpv loops the file itself (`loop-file`), seamlessly and
  /// without [completed] firing at each wrap.
  Future<void> setLoopFile(bool loop) async {
    if (_disposed) return;
    _loopFile = loop;
    notifyListeners();
    await _setMpv('loop-file', loop ? 'inf' : 'no');
  }

  /// Rotates the picture by [degrees] (0, 90, 180 or 270) for this file.
  Future<void> setRotation(int degrees) async {
    if (_disposed) return;
    _rotation = ((degrees % 360) + 360) % 360;
    notifyListeners();
    await _setMpv('video-rotate', '$_rotation');
  }

  /// Steps one frame forward or back (mpv pauses on the stepped frame).
  Future<void> frameStep({bool forward = true}) async {
    if (_disposed) return;
    final platform = _player?.platform;
    if (platform is! NativePlayer) return;
    await _guard(
      'frameStep',
      () => platform.command([forward ? 'frame-step' : 'frame-back-step']),
    );
  }

  /// Sets or clears the A-B loop points (`null` clears that point).
  Future<void> setAbLoop(Duration? a, Duration? b) async {
    if (_disposed) return;
    _abLoopA = a;
    _abLoopB = b;
    notifyListeners();
    await _setMpv('ab-loop-a', a == null ? 'no' : mpvSeconds(a));
    await _setMpv('ab-loop-b', b == null ? 'no' : mpvSeconds(b));
  }

  /// Picks an audio track by mpv id (`auto` restores the default).
  Future<void> selectAudioTrack(String id) async {
    if (_disposed) return;
    final track = id == 'auto'
        ? AudioTrack.auto()
        : _audioTracks.where((t) => t.id == id).firstOrNull;
    if (track == null) return;
    await _guard('selectAudioTrack', () async => _player?.setAudioTrack(track));
  }

  /// Picks an embedded subtitle track by mpv id (`no` turns subtitles off).
  /// External subtitle files are never loaded (`sub-auto=no`).
  Future<void> selectSubtitleTrack(String id) async {
    if (_disposed) return;
    final track = switch (id) {
      'no' => SubtitleTrack.no(),
      'auto' => SubtitleTrack.auto(),
      _ => _subtitleTracks.where((t) => t.id == id).firstOrNull,
    };
    if (track == null) return;
    await _guard(
      'selectSubtitleTrack',
      () async => _player?.setSubtitleTrack(track),
    );
  }

  void _resetPerFileState() {
    _rotation = 0;
    _abLoopA = null;
    _abLoopB = null;
    _audioTracks = const [];
    _subtitleTracks = const [];
    _audioTrackId = 'auto';
    _subtitleTrackId = 'auto';
    _videoWidth = null;
    _videoHeight = null;
    _isBuffering = false;
    _pastRestartThreshold = false;
    _position = Duration.zero;
    positionNotifier.value = Duration.zero;
    _duration = Duration.zero;
    bufferNotifier.value = Duration.zero;
  }

  /// Saves (or forgets) the active video's resume point. Only trusts the
  /// position once this file has actually played, so a quick swipe through a
  /// video never overwrites its saved spot with 0.
  void _rememberResumePoint() {
    final id = _activeEntryId;
    if (id == null || !_hasPlaybackProgress) return;
    final keep = resumePointToKeep(_position, _duration);
    if (keep == null) {
      _resumePoints.remove(id);
    } else {
      _resumePoints[id] = keep;
    }
  }

  Future<void> _setMpv(String property, String value) async {
    final platform = _player?.platform;
    if (_disposed || platform is! NativePlayer) return;
    await _guard(
      'set $property',
      () => platform.setProperty(property, value, waitForInitialization: false),
    );
  }

  /// Runs a best-effort mpv call. A failure here (a property this libmpv
  /// build lacks, a step past the first frame) must not break playback, so it
  /// is reported to the debug log rather than the user.
  Future<void> _guard(String what, Future<void> Function() action) async {
    try {
      await action();
    } catch (e) {
      debugPrint('PyxisVideoController: $what failed: $e');
    }
  }

  /// Captures the current video frame as in-memory JPEG bytes (no temp files).
  Future<Uint8List?> captureFrameJpeg() async {
    if (_disposed) return null;
    final p = _player;
    if (p == null) return null;
    try {
      return await p.screenshot(format: 'image/jpeg');
    } catch (_) {
      return null;
    }
  }

  /// Immediately stops playback and clears active video state on vault lock
  /// or player exit. Lock passes [forgetResumePoints] so no trace of what was
  /// watched survives it.
  Future<void> stopOnLock({bool forgetResumePoints = false}) {
    final gen = ++_opGen;
    if (forgetResumePoints) {
      _resumePoints.clear();
    } else {
      _rememberResumePoint();
    }
    _activeEntryId = null;
    _resetPerFileState();
    _pendingDemuxerFormat = null;
    _pendingDeinterlace = false;
    _pendingStart = null;
    _isPlaying = false;
    _hasPlaybackProgress = false;
    _errorMessage = null;
    if (!_disposed) {
      notifyListeners();
    }
    return _enqueue(() async {
      // If a newer `openEntry` has already arrived, let it handle stopping the
      // previous stream rather than wiping out the new open.
      if (gen != _opGen) return;
      try {
        await _player?.stop();
      } catch (_) {
        // Best-effort stop during lock or screen teardown.
      }
    });
  }

  @override
  void dispose() {
    _disposed = true;
    ++_opGen;
    _initFuture = null;
    for (final sub in _subs) {
      unawaited(sub.cancel());
    }
    _subs.clear();
    final p = _player;
    _player = null;
    _videoController = null;
    if (p != null) {
      unawaited(
        _opChain.whenComplete(() async {
          try {
            await p.dispose();
          } catch (_) {}
        }),
      );
    }
    _resumePoints.clear();
    unawaited(_completedCtrl.close());
    unawaited(_errorCtrl.close());
    positionNotifier.dispose();
    bufferNotifier.dispose();
    super.dispose();
  }
}
