import 'dart:async';
import 'dart:typed_data';

import 'package:media_kit/media_kit.dart';
import 'package:media_kit_video/media_kit_video.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/media/libmpv_library.dart';
import 'package:pyxis/media/video_controller.dart';

/// Generates a single video thumbnail in the background when Rust's primary
/// thumbnailer (`ffmpeg` on desktop, `MediaMetadataRetriever` on Android)
/// returns `false`.
abstract class VideoThumbnailer {
  /// Extracts and persists a thumbnail for [entryId]. Returns `true` if a
  /// thumbnail was saved.
  Future<bool> generate(String entryId, {String? entryName});

  /// Cancels any in-flight extraction and stops underlying playback immediately.
  Future<void> cancelAndStop();

  /// Disposes native resources cleanly.
  Future<void> dispose();
}

/// Headless `libmpv` background video thumbnailer backed by a single
/// lazily-initialized, strictly serialized `media_kit` [Player] +
/// [VideoController].
///
/// Used as a fallback when `handle.generateVideoThumb(id: entryId)` returns
/// `false` — covering pyxisOS (no `ffmpeg`), desktop systems without `ffmpeg`,
/// and Android containers `MediaMetadataRetriever` cannot decode (e.g. MKV,
/// AVI, VOB, WMV).
///
/// Streams strictly in RAM through the custom `pyxis://` `mpv_stream_cb_add_ro`
/// protocol with all Pyxis `libmpv` hardening options enabled, never writes
/// temporary files or playlist files, and zero-fills JPEG byte buffers on wipe.
class BackgroundVideoThumbnailer implements VideoThumbnailer {
  BackgroundVideoThumbnailer({
    required this.handle,
    this.timeout = const Duration(seconds: 10),
  });

  final PyxisHandle handle;
  final Duration timeout;

  Player? _player;
  VideoController? _videoController;
  Future<void>? _initFuture;
  Future<void> _opChain = Future<void>.value();
  int _gen = 0;
  bool _streamProtocolAttached = false;
  bool _disposed = false;
  String? _pendingDemuxerFormat;
  void Function()? _cancelActive;

  Future<T> _enqueue<T>(Future<T> Function() action, {required T fallback}) {
    final completer = Completer<T>();
    final next = _opChain.then((_) async {
      try {
        completer.complete(await action());
      } catch (_) {
        if (!completer.isCompleted) {
          completer.complete(fallback);
        }
      }
    });
    _opChain = next.catchError((_) {});
    return completer.future;
  }

  Future<void> _ensureReady() {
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
        osc: false,
        protocolWhitelist: ['none'],
      ),
    );
    _player = player;

    // Configure libmpv hardening properties and register `pyxis://` BEFORE
    // creating `VideoController` so the video render/texture thread never
    // races property mutations or protocol registration.
    await _tryAttachMpvStream(player);
    if (_disposed) return;

    // `libmpv`'s `screenshot` command requires an active video output (not
    // `vo=null`). Disable hardware acceleration to match `hwdec=no`.
    final vc = VideoController(
      player,
      configuration: const VideoControllerConfiguration(
        enableHardwareAcceleration: false,
      ),
    );
    _videoController = vc;
    // Prevent unhandled async errors if platform video output is unavailable.
    unawaited(vc.platform.future.then<void>((_) {}, onError: (_) {}));
  }

  Future<void> _tryAttachMpvStream(Player player) async {
    try {
      final platform = player.platform;
      if (platform == null) return;
      final mpvHandleAddr = await platform.handle;
      if (mpvHandleAddr == 0) return;

      if (platform is NativePlayer) {
        for (final entry in const <String, String>{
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
          'demuxer-lavf-o': 'protocol_whitelist=none',
          'ao': 'null',
          'aid': 'no',
          'sid': 'no',
          'hwdec': 'no',
          'demuxer-max-bytes': '16MiB',
          'demuxer-max-back-bytes': '0',
        }.entries) {
          await platform.setProperty(
            entry.key,
            entry.value,
            waitForInitialization: false,
          );
        }

        // Pin `demuxer-lavf-format` strictly per-file via `file-local-options/`
        // so global auto-probing is never mutated (setting global
        // `demuxer-lavf-format` to `""` fails on MP4/MKV/WebM in libmpv 0.36).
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
        });
      }

      final addRoAddr = LibmpvLibrary.streamCbAddRoAddress();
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

  Future<bool> _hasVideoProblem(String entryId) async {
    try {
      return (await handle.videoProblem(id: entryId)) != null;
    } catch (_) {
      return true;
    }
  }

  Duration _remaining(DateTime deadline) {
    final diff = deadline.difference(DateTime.now());
    return diff.isNegative ? Duration.zero : diff;
  }

  Future<void> _stopPlayerQuietly() async {
    final p = _player;
    if (p == null) return;
    try {
      await p.stop();
    } catch (_) {}
  }

  @override
  Future<bool> generate(String entryId, {String? entryName}) {
    if (_disposed) return Future<bool>.value(false);
    final gen = _gen;
    return _enqueue<bool>(
      () => _extractOne(entryId, entryName, gen),
      fallback: false,
    );
  }

  Future<bool> _extractOne(String entryId, String? entryName, int gen) async {
    if (_disposed || gen != _gen) return false;
    if (await _hasVideoProblem(entryId)) return false;
    if (_disposed || gen != _gen) return false;

    final deadline = DateTime.now().add(timeout);
    try {
      await _ensureReady();
    } catch (_) {
      return false;
    }
    if (_disposed || gen != _gen) return false;

    final player = _player;
    if (player == null || _videoController == null || !_streamProtocolAttached) {
      return false;
    }

    final uri = PyxisVideoController.playbackUri(
      entryId,
      streamProtocolAttached: _streamProtocolAttached,
    );
    if (uri == null) return false;

    _pendingDemuxerFormat = PyxisVideoController.demuxerFormatForName(
      entryName,
    );

    final frameReady = Completer<bool>();
    final subs = <StreamSubscription<dynamic>>[];
    Timer? overallTimer;
    Timer? settleTimer;
    var width = 0;
    var height = 0;
    var duration = Duration.zero;
    var sought = false;
    var seekTarget = Duration.zero;

    void finish(bool ok) {
      if (!frameReady.isCompleted) {
        frameReady.complete(ok);
      }
    }

    _cancelActive = () => finish(false);

    void maybeAdvance(Duration pos) {
      if (frameReady.isCompleted || width <= 0 || height <= 0) return;
      if (!sought) {
        if (duration >= const Duration(seconds: 3)) {
          sought = true;
          seekTarget = const Duration(seconds: 2);
          unawaited(player.seek(seekTarget).catchError((_) {}));
          settleTimer?.cancel();
          settleTimer = Timer(
            const Duration(milliseconds: 900),
            () => finish(true),
          );
          return;
        }
        if (duration >= const Duration(seconds: 2)) {
          sought = true;
          seekTarget = const Duration(seconds: 1);
          unawaited(player.seek(seekTarget).catchError((_) {}));
          settleTimer?.cancel();
          settleTimer = Timer(
            const Duration(milliseconds: 900),
            () => finish(true),
          );
          return;
        }
      }
      if (sought && pos >= seekTarget - const Duration(milliseconds: 250)) {
        finish(true);
        return;
      }
      if (!sought && pos > Duration.zero) {
        finish(true);
        return;
      }
      settleTimer ??= Timer(
        const Duration(milliseconds: 350),
        () => finish(true),
      );
    }

    Uint8List? bytes;
    try {
      final rem = _remaining(deadline);
      if (rem == Duration.zero) return false;
      overallTimer = Timer(rem, () => finish(false));

      subs.add(
        player.stream.width.listen((w) {
          if (w != null && w > 0) {
            width = w;
            maybeAdvance(player.state.position);
          }
        }),
      );
      subs.add(
        player.stream.height.listen((h) {
          if (h != null && h > 0) {
            height = h;
            maybeAdvance(player.state.position);
          }
        }),
      );
      subs.add(
        player.stream.duration.listen((d) {
          if (d > Duration.zero) {
            duration = d;
            maybeAdvance(player.state.position);
          }
        }),
      );
      subs.add(
        player.stream.position.listen((pos) {
          maybeAdvance(pos);
        }),
      );
      subs.add(
        player.stream.completed.listen((done) {
          if (!done) return;
          finish(width > 0 && height > 0);
        }),
      );
      subs.add(
        player.stream.error.listen((err) {
          if (err.isEmpty) return;
          if (!PyxisVideoController.isTransientDecoderError(err)) {
            finish(false);
            return;
          }
          unawaited(
            _hasVideoProblem(entryId).then((problem) {
              if (problem) finish(false);
            }),
          );
        }),
      );

      // Load via `stop` + `pause` + `add` (`loadfile`) + `jump(0)` instead of
      // `player.open(Media(...))` so media_kit never creates a temporary
      // playlist file on disk.
      await player.stop();
      if (_disposed || gen != _gen) return false;
      await player.pause();
      if (_disposed || gen != _gen) return false;
      await player.setVolume(0);
      if (_disposed || gen != _gen) return false;
      await player.add(Media(uri));
      if (_disposed || gen != _gen) return false;
      await player.jump(0);
      if (_disposed || gen != _gen) return false;

      if (await _hasVideoProblem(entryId)) return false;

      final decoded = await frameReady.future;
      if (!decoded || _disposed || gen != _gen) return false;

      await player.pause();
      if (_disposed || gen != _gen) return false;

      final capRemaining = _remaining(deadline);
      if (capRemaining == Duration.zero) return false;
      bytes = await player
          .screenshot(format: 'image/jpeg')
          .timeout(capRemaining, onTimeout: () => null);
      if ((bytes == null || bytes.isEmpty) &&
          !_disposed &&
          gen == _gen &&
          _remaining(deadline) > const Duration(milliseconds: 250)) {
        await Future<void>.delayed(const Duration(milliseconds: 150));
        if (!_disposed && gen == _gen) {
          bytes = await player
              .screenshot(format: 'image/jpeg')
              .timeout(_remaining(deadline), onTimeout: () => null);
        }
      }
    } catch (_) {
      return false;
    } finally {
      overallTimer?.cancel();
      settleTimer?.cancel();
      _cancelActive = null;
      for (final sub in subs) {
        unawaited(sub.cancel());
      }
      subs.clear();
      _pendingDemuxerFormat = null;
      await _stopPlayerQuietly();
    }

    if (bytes == null || bytes.isEmpty) return false;
    try {
      if (_disposed || gen != _gen) return false;
      await handle.saveVideoThumb(id: entryId, bytes: bytes);
      return !_disposed && gen == _gen;
    } catch (_) {
      return false;
    } finally {
      // Zero-fill temporary JPEG screenshot bytes in RAM.
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  @override
  Future<void> cancelAndStop() {
    _gen++;
    _cancelActive?.call();
    if (_player == null) return Future<void>.value();
    return _enqueue<void>(_stopPlayerQuietly, fallback: null);
  }

  @override
  Future<void> dispose() async {
    _disposed = true;
    _gen++;
    _cancelActive?.call();
    _initFuture = null;
    await _opChain;
    final p = _player;
    _player = null;
    _videoController = null;
    if (p != null) {
      try {
        await p.dispose();
      } catch (_) {}
    }
  }
}
