import 'dart:async';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:media_kit/media_kit.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/media/libmpv_library.dart';
import 'package:pyxis/media/media_problem.dart';
import 'package:pyxis/media/video_controller.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/platform/pyxis_os.dart';

/// Repeat mode for the encrypted in-vault audio player.
enum AudioRepeatMode { off, all, one }

/// Playback speed steps exposed in the audio mini-player & Now Playing sheet.
const List<double> kAudioPlaybackSpeeds = [0.75, 1.0, 1.25, 1.5, 2.0];

/// Encrypted audio player controller backed by `media_kit` (`libmpv`) with
/// zero-socket in-memory `pyxis://` streaming via `mpv_stream_cb_add_ro`.
///
/// When [handle] is `null` (e.g. headless widget tests with `FakePyxisBackend`),
/// all queue, shuffle, repeat, speed, and Lock-teardown state transitions run
/// cleanly in pure Dart without spawning native `libmpv`.
class PyxisAudioController extends ChangeNotifier {
  PyxisAudioController({
    required this.handle,
    this.onPlaybackActivity,
    Random? random,
  }) : _rng = random ?? Random();

  final PyxisHandle? handle;
  final VoidCallback? onPlaybackActivity;

  Player? _player;
  Future<void>? _initFuture;
  Future<void> _opChain = Future<void>.value();
  int _opGen = 0;
  bool _streamProtocolAttached = false;
  bool _disposed = false;
  final Random _rng;

  List<FfiEntryInfo> _queue = const [];
  List<int> _shuffleOrder = const [];
  int _currentIndex = -1;
  bool _isPlaying = false;
  bool _shuffle = false;
  AudioRepeatMode _repeatMode = AudioRepeatMode.off;
  double _speed = 1.0;
  double _volume = 100.0;
  double _volumeBeforeMute = 100.0;
  Duration _position = Duration.zero;
  Duration _duration = Duration.zero;
  bool _pastRestartThreshold = false;
  String? _errorMessage;
  DateTime _lastActivityPing = DateTime.fromMillisecondsSinceEpoch(0);

  /// High-frequency position notifier so scrubbers repaint smoothly without
  /// rebuilding the entire `VaultShell`.
  final ValueNotifier<Duration> positionNotifier = ValueNotifier<Duration>(
    Duration.zero,
  );

  final List<StreamSubscription<dynamic>> _subs = [];

  List<FfiEntryInfo> get queue => List.unmodifiable(_queue);
  List<int> get shuffleOrder => List.unmodifiable(_shuffleOrder);
  int get currentIndex => _currentIndex;
  FfiEntryInfo? get currentTrack =>
      (_currentIndex >= 0 && _currentIndex < _queue.length)
          ? _queue[_currentIndex]
          : null;
  bool get isActive => currentTrack != null;
  bool get isPlaying => _isPlaying;
  bool get shuffle => _shuffle;
  AudioRepeatMode get repeatMode => _repeatMode;
  double get speed => _speed;
  double get volume => _volume;
  bool get isMuted => _volume <= 0.0;
  Duration get position => _position;
  Duration get duration => _duration;
  String? get errorMessage => _errorMessage;
  bool get usesInMemoryStream => _streamProtocolAttached;

  List<int> get _playOrder {
    if (_shuffle && _shuffleOrder.length == _queue.length) {
      return _shuffleOrder;
    }
    return List<int>.generate(_queue.length, (i) => i);
  }

  void _rebuildShuffleOrder({int? anchorIndex}) {
    if (_queue.isEmpty) {
      _shuffleOrder = const [];
      return;
    }
    final hasAnchor =
        anchorIndex != null && anchorIndex >= 0 && anchorIndex < _queue.length;
    final rest = <int>[
      for (var i = 0; i < _queue.length; i++)
        if (!hasAnchor || i != anchorIndex) i,
    ];
    for (var i = rest.length - 1; i > 0; i--) {
      final j = _rng.nextInt(i + 1);
      final tmp = rest[i];
      rest[i] = rest[j];
      rest[j] = tmp;
    }
    _shuffleOrder = hasAnchor ? [anchorIndex, ...rest] : rest;
  }

  bool get hasNext {
    if (_queue.isEmpty) return false;
    if (_queue.length <= 1 && _repeatMode == AudioRepeatMode.off) return false;
    if (_repeatMode != AudioRepeatMode.off) return true;
    final order = _playOrder;
    final pos = order.indexOf(_currentIndex);
    return pos >= 0 && pos + 1 < order.length;
  }

  bool get hasPrevious {
    if (_queue.isEmpty) return false;
    if (_repeatMode != AudioRepeatMode.off) return true;
    if (_position.inSeconds >= 3) return true;
    final order = _playOrder;
    final pos = order.indexOf(_currentIndex);
    return pos > 0;
  }

  Future<void> _ensureReady() {
    if (_disposed || handle == null) return Future<void>.value();
    return _initFuture ??= _initialize().catchError((Object err, StackTrace st) {
      if (!_disposed) {
        _initFuture = null;
      }
      Error.throwWithStackTrace(err, st);
    });
  }

  Future<void> _initialize() async {
    final h = handle;
    if (_disposed || h == null) return;

    final player = Player(
      configuration: const PlayerConfiguration(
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
        final past = pos.inSeconds >= 3;
        if (past != _pastRestartThreshold) {
          _pastRestartThreshold = past;
          notifyListeners();
        }
        if (_isPlaying) {
          final now = DateTime.now();
          if (now.difference(_lastActivityPing) >= const Duration(seconds: 5)) {
            _lastActivityPing = now;
            onPlaybackActivity?.call();
          }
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
      player.stream.error.listen((err) {
        if (_disposed || err.isEmpty) return;
        _errorMessage = err;
        notifyListeners();
        unawaited(_explainError());
      }),
    );
    _subs.add(
      player.stream.completed.listen((completed) {
        if (_disposed || !completed || !isActive) return;
        unawaited(_handleTrackCompleted());
      }),
    );

    await _tryAttachMpvStream(player, h);
    if (!_disposed) {
      notifyListeners();
    }
  }

  Future<void> _tryAttachMpvStream(Player player, PyxisHandle h) async {
    try {
      final platform = player.platform;
      if (platform == null) return;
      final mpvHandleAddr = await platform.handle;
      if (mpvHandleAddr == 0) return;

      if (platform is NativePlayer) {
        for (final entry in const <String, String>{
          'vid': 'no',
          'cache-on-disk': 'no',
          'save-position-on-quit': 'no',
          'write-filename-in-watch-later-config': 'no',
          'gpu-shader-cache': 'no',
          'ytdl': 'no',
          'load-scripts': 'no',
          'load-unsafe-playlists': 'no',
          'access-references': 'no',
          'sub-auto': 'no',
          'audio-file-auto': 'no',
          'demuxer-lavf-o': 'protocol_whitelist=[http,tcp]',
          'demuxer-max-bytes': '16777216',
          'demuxer-max-back-bytes': '8388608',
        }.entries) {
          await platform.setProperty(
            entry.key,
            entry.value,
            waitForInitialization: false,
          );
        }
      }

      final addRoAddr = _resolveMpvStreamCbAddRo();
      if (addRoAddr == 0) return;
      h.attachMpvStreamProtocol(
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

  Future<void> _enqueue(Future<void> Function() action) {
    final next = _opChain.then((_) async {
      try {
        await action();
      } catch (e) {
        if (!_disposed) rethrow;
      }
    });
    _opChain = next.catchError((_) {});
    return next;
  }

  /// Starts playing [tracks] from [startIndex].
  Future<void> playQueue(
    List<FfiEntryInfo> tracks, {
    int startIndex = 0,
  }) async {
    if (_disposed || tracks.isEmpty) return;
    _queue = List<FfiEntryInfo>.from(tracks);
    final idx = startIndex.clamp(0, _queue.length - 1);
    if (_shuffle) {
      _rebuildShuffleOrder(anchorIndex: idx);
    } else {
      _shuffleOrder = const [];
    }
    await playIndex(idx);
  }

  /// Resolves the playback URI for audio track [entryId].
  ///
  /// Uses `pyxis://` when [streamProtocolAttached] is true. Otherwise fails
  /// closed on pyxisOS (`LAW-05.4`) without calling [fetchLoopbackBase].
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
    final baseUrl = await fetchLoopbackBase();
    if (baseUrl == null || baseUrl.isEmpty) {
      return null;
    }
    return PyxisVideoController.buildFallbackVideoUri(baseUrl, entryId);
  }

  /// Replaces what libmpv said by the reason Rust noted, if there is one.
  Future<void> _explainError() async {
    final (h, id, gen) = (handle, currentTrack?.id, _opGen);
    if (h == null || id == null) return;
    final String? problem;
    try {
      problem = await h.videoProblem(id: id);
    } on FfiError {
      return; // Locked in the meantime.
    }
    if (problem == null || _disposed || gen != _opGen) return;
    _errorMessage = describeMediaProblem(problem, kind: 'audio file');
    notifyListeners();
  }

  /// Plays the track at [index] in the current queue.
  Future<void> playIndex(int index) async {
    if (_disposed || index < 0 || index >= _queue.length) return;
    final gen = ++_opGen;
    _currentIndex = index;
    _errorMessage = null;
    _position = Duration.zero;
    _duration = Duration.zero;
    _pastRestartThreshold = false;
    positionNotifier.value = Duration.zero;
    final entry = _queue[index];

    if (handle == null) {
      _isPlaying = true;
      onPlaybackActivity?.call();
      notifyListeners();
      return;
    }

    notifyListeners();
    await _enqueue(() async {
      if (_disposed || gen != _opGen) return;
      await _ensureReady();
      if (_disposed || gen != _opGen) return;

      final player = _player;
      final h = handle;
      if (player == null || h == null) return;

      final uri = await resolvePlaybackUri(
        entryId: entry.id,
        streamProtocolAttached: _streamProtocolAttached,
        fetchLoopbackBase: h.videoSource,
      );
      if (_disposed || gen != _opGen) return;
      if (uri == null) {
        _errorMessage = isPyxisOs
            ? 'In-memory audio playback (pyxis://) is unavailable on pyxisOS.'
            : 'Could not start encrypted audio stream.';
        notifyListeners();
        return;
      }

      // Load directly via `stop` + `pause` + `add` (`loadfile`) + `jump(0)`
      // rather than `player.open`, because media_kit's `open()` writes a
      // temporary playlist file and invokes `loadlist`, which both touches disk
      // (leaking loopback URIs/tokens) AND causes libmpv to reject custom
      // `mpv_stream_cb_add_ro` (`pyxis://`) URLs with `--load-unsafe-playlists`.
      // `player.add()` appends without selecting index 0 after `player.stop()`,
      // so `jump(0)` is required to start loading and playing the track.
      await player.stop();
      if (_disposed || gen != _opGen) return;
      await player.pause();
      if (_disposed || gen != _opGen) return;
      await player.add(Media(uri));
      if (_disposed || gen != _opGen) return;
      await player.jump(0);
      if (_disposed || gen != _opGen) return;
      await player.setRate(_speed);
      if (_disposed || gen != _opGen) return;
      await player.setVolume(_volume);
      if (_disposed || gen != _opGen) return;
      onPlaybackActivity?.call();
    });
  }

  Future<void> togglePlayPause() async {
    if (_disposed || !isActive) return;
    if (handle == null) {
      _isPlaying = !_isPlaying;
      if (_isPlaying) onPlaybackActivity?.call();
      notifyListeners();
      return;
    }
    await _player?.playOrPause();
  }

  Future<void> pause() async {
    if (_disposed || !_isPlaying) return;
    if (handle == null) {
      _isPlaying = false;
      notifyListeners();
      return;
    }
    await _player?.pause();
  }

  Future<void> seek(Duration position) async {
    if (_disposed || !isActive) return;
    final clamped = position < Duration.zero
        ? Duration.zero
        : (_duration > Duration.zero && position > _duration
              ? _duration
              : position);
    _position = clamped;
    positionNotifier.value = clamped;
    final past = clamped.inSeconds >= 3;
    final thresholdFlipped = past != _pastRestartThreshold;
    _pastRestartThreshold = past;
    if (handle == null) {
      notifyListeners();
      return;
    }
    if (thresholdFlipped) {
      notifyListeners();
    }
    await _player?.seek(clamped);
  }

  Future<void> setSpeed(double rate) async {
    if (_disposed) return;
    _speed = rate.clamp(0.5, 2.5);
    if (handle != null) {
      await _player?.setRate(_speed);
    }
    notifyListeners();
  }

  Future<void> cycleSpeed() async {
    final idx = kAudioPlaybackSpeeds.indexWhere((s) => (s - _speed).abs() < 0.05);
    final next = kAudioPlaybackSpeeds[(idx + 1) % kAudioPlaybackSpeeds.length];
    await setSpeed(next);
  }

  Future<void> setVolume(double volume) async {
    if (_disposed) return;
    _volume = volume.clamp(0.0, 100.0);
    if (_volume > 0.0) {
      _volumeBeforeMute = _volume;
    }
    if (handle != null) {
      await _player?.setVolume(_volume);
    }
    notifyListeners();
  }

  Future<void> toggleMute() async {
    if (_disposed) return;
    if (_volume > 0.0) {
      _volumeBeforeMute = _volume;
      await setVolume(0.0);
    } else {
      await setVolume(_volumeBeforeMute > 0.0 ? _volumeBeforeMute : 100.0);
    }
  }

  void toggleShuffle() {
    _shuffle = !_shuffle;
    if (_shuffle) {
      _rebuildShuffleOrder(
        anchorIndex: _currentIndex >= 0 ? _currentIndex : null,
      );
    } else {
      _shuffleOrder = const [];
    }
    notifyListeners();
  }

  void cycleRepeatMode() {
    _repeatMode = switch (_repeatMode) {
      AudioRepeatMode.off => AudioRepeatMode.all,
      AudioRepeatMode.all => AudioRepeatMode.one,
      AudioRepeatMode.one => AudioRepeatMode.off,
    };
    notifyListeners();
  }

  Future<void> next() async {
    if (_disposed || _queue.isEmpty) return;
    if (_queue.length <= 1) {
      if (_repeatMode != AudioRepeatMode.off) {
        await playIndex(0);
      }
      return;
    }
    final order = _playOrder;
    final pos = order.indexOf(_currentIndex);
    if (pos >= 0 && pos + 1 < order.length) {
      await playIndex(order[pos + 1]);
      return;
    }
    if (_repeatMode == AudioRepeatMode.all) {
      if (_shuffle) {
        final prev = _currentIndex;
        _rebuildShuffleOrder();
        if (_shuffleOrder.length > 1 && _shuffleOrder.first == prev) {
          final tmp = _shuffleOrder[1];
          _shuffleOrder[1] = _shuffleOrder[0];
          _shuffleOrder[0] = tmp;
        }
        await playIndex(_shuffleOrder.first);
      } else {
        await playIndex(0);
      }
    } else if (_repeatMode == AudioRepeatMode.one) {
      await playIndex(order.first);
    }
  }

  Future<void> previous() async {
    if (_disposed || _queue.isEmpty) return;
    if (_position.inSeconds >= 3) {
      await seek(Duration.zero);
      return;
    }
    final order = _playOrder;
    final pos = order.indexOf(_currentIndex);
    if (pos > 0) {
      await playIndex(order[pos - 1]);
    } else if (_repeatMode == AudioRepeatMode.all) {
      await playIndex(order.last);
    } else {
      await seek(Duration.zero);
    }
  }

  /// Prunes deleted vault entries from the active queue and shuffle order.
  /// If the currently playing track was deleted, playback stops cleanly.
  Future<void> removeDeletedEntries(Set<String> ids) async {
    if (_disposed || ids.isEmpty || _queue.isEmpty) return;
    if (!_queue.any((e) => ids.contains(e.id))) return;

    final activeId = currentTrack?.id;
    final activeDeleted = activeId != null && ids.contains(activeId);

    final newQueue = <FfiEntryInfo>[];
    final oldToNew = <int, int>{};
    for (var i = 0; i < _queue.length; i++) {
      if (!ids.contains(_queue[i].id)) {
        oldToNew[i] = newQueue.length;
        newQueue.add(_queue[i]);
      }
    }

    if (newQueue.isEmpty) {
      await stopOnLock();
      return;
    }

    _queue = newQueue;
    if (_shuffle) {
      final remapped = <int>[
        for (final oldIdx in _shuffleOrder)
          if (oldToNew.containsKey(oldIdx)) oldToNew[oldIdx]!,
      ];
      if (remapped.length == newQueue.length) {
        _shuffleOrder = remapped;
      } else {
        _rebuildShuffleOrder(
          anchorIndex: activeDeleted ? null : oldToNew[_currentIndex],
        );
      }
    } else {
      _shuffleOrder = const [];
    }

    if (activeDeleted) {
      _opGen++;
      _currentIndex = -1;
      _isPlaying = false;
      _position = Duration.zero;
      _duration = Duration.zero;
      _pastRestartThreshold = false;
      _errorMessage = null;
      positionNotifier.value = Duration.zero;
      if (!_disposed) {
        notifyListeners();
      }
      final player = _player;
      if (player != null) {
        await _enqueue(() async {
          try {
            await player.stop();
          } catch (_) {}
        });
      }
      return;
    }

    if (_currentIndex >= 0) {
      _currentIndex = oldToNew[_currentIndex] ?? -1;
    }
    if (!_disposed) {
      notifyListeners();
    }
  }

  Future<void> _handleTrackCompleted() async {
    if (_disposed || !isActive) return;
    if (_repeatMode == AudioRepeatMode.one) {
      await seek(Duration.zero);
      if (handle != null) {
        await _player?.play();
      } else {
        _isPlaying = true;
        notifyListeners();
      }
      return;
    }
    if (hasNext) {
      await next();
    } else {
      _isPlaying = false;
      notifyListeners();
    }
  }

  /// Stops playback and dismisses the mini-player bar.
  Future<void> stop() => stopOnLock();

  /// Immediately halts encrypted audio streaming and wipes all queue state on
  /// vault Lock.
  Future<void> stopOnLock() async {
    _opGen++;
    _queue = const [];
    _shuffleOrder = const [];
    _currentIndex = -1;
    _isPlaying = false;
    _position = Duration.zero;
    _duration = Duration.zero;
    _pastRestartThreshold = false;
    _errorMessage = null;
    positionNotifier.value = Duration.zero;
    if (!_disposed) {
      notifyListeners();
    }
    final player = _player;
    if (player != null) {
      await _enqueue(() async {
        try {
          await player.stop();
        } catch (_) {}
      });
    }
  }

  @override
  void dispose() {
    _disposed = true;
    _opGen++;
    for (final s in _subs) {
      unawaited(s.cancel());
    }
    _subs.clear();
    final player = _player;
    _player = null;
    if (player != null) {
      unawaited(player.dispose().catchError((_) {}));
    }
    positionNotifier.dispose();
    super.dispose();
  }
}
