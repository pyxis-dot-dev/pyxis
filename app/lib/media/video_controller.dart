import 'dart:async';
import 'dart:ffi' as ffi;
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:media_kit/media_kit.dart';
import 'package:media_kit_video/media_kit_video.dart';
import 'package:pyxis/bridge/api.dart';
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
  String? _errorMessage;
  bool _isPlaying = false;
  bool _hasPlaybackProgress = false;
  Duration _position = Duration.zero;
  Duration _duration = Duration.zero;
  DateTime _lastActivityPing = DateTime.fromMillisecondsSinceEpoch(0);

  /// Dedicated high-frequency notifier for playback position so progress bars
  /// can repaint without rebuilding the entire `VideoPlayerScreen` 60×/sec.
  final ValueNotifier<Duration> positionNotifier = ValueNotifier<Duration>(
    Duration.zero,
  );

  final List<StreamSubscription<dynamic>> _subs = [];

  VideoController? get videoController => _videoController;
  Player? get player => _player;
  String? get activeEntryId => _activeEntryId;
  String? get errorMessage => _errorMessage;
  bool get isPlaying => _isPlaying;
  bool get usesInMemoryStream => _streamProtocolAttached;
  Duration get position => _position;
  Duration get duration => _duration;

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
        var clearedError = false;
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
              clearedError = true;
            }
          }
        }
        if (clearedError) {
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

  static int _resolveMpvStreamCbAddRo() {
    final envPath = Platform.environment['LIBMPV_LIBRARY_PATH'];
    final candidates = <String>[
      if (envPath != null && envPath.isNotEmpty) envPath,
      if (Platform.isLinux) ...['libmpv.so.2', 'libmpv.so', 'libmpv.so.1'],
      if (Platform.isAndroid) ...['libmpv.so', 'libmpv.so.2'],
      if (Platform.isWindows) ...['libmpv-2.dll', 'mpv-2.dll', 'mpv-1.dll'],
      if (Platform.isMacOS) ...[
        'Mpv.framework/Mpv',
        'libmpv.2.dylib',
        'libmpv.dylib',
      ],
    ];
    for (final name in candidates) {
      try {
        final lib = ffi.DynamicLibrary.open(name);
        return lib.lookup<ffi.Void>('mpv_stream_cb_add_ro').address;
      } catch (_) {}
    }
    try {
      return ffi.DynamicLibrary.process()
          .lookup<ffi.Void>('mpv_stream_cb_add_ro')
          .address;
    } catch (_) {
      return 0;
    }
  }

  /// Builds the loopback fallback video URL matching `loopback.rs`'s
  /// `/v/<token>/video/<id>` route, handling trailing slashes cleanly.
  ///
  /// Forbidden on pyxisOS (`LAW-05.4`): throws [StateError] if called there.
  @visibleForTesting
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

  /// Returns the explicit per-file `demuxer-lavf-format` value to pin for
  /// [fileName], or `null` to let libmpv auto-probe standard containers.
  @visibleForTesting
  static String? demuxerFormatForName(String? fileName) {
    if (fileName != null && fileName.toLowerCase().endsWith('.avi')) {
      return 'avi';
    }
    return null;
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
  Future<void> openEntry(
    String entryId, {
    String? fileName,
    bool autoPlay = true,
  }) {
    if (_disposed) return Future<void>.value();
    final gen = ++_opGen;
    _errorMessage = null;
    _hasPlaybackProgress = false;
    _activeEntryId = entryId;
    notifyListeners();

    return _enqueue(() async {
      if (_disposed || gen != _opGen) return;
      await ensureReady();
      if (_disposed || gen != _opGen || _player == null) return;

      _pendingDemuxerFormat = demuxerFormatForName(fileName);

      final uri = await resolvePlaybackUri(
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

  Future<void> seek(Duration position) async {
    if (_disposed) return;
    try {
      await _player?.seek(position);
    } catch (_) {}
  }

  Future<void> setVolume(double volume) async {
    if (_disposed) return;
    try {
      await _player?.setVolume(volume.clamp(0.0, 100.0));
    } catch (_) {}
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
  /// or player exit.
  Future<void> stopOnLock() {
    final gen = ++_opGen;
    _activeEntryId = null;
    _pendingDemuxerFormat = null;
    _isPlaying = false;
    _hasPlaybackProgress = false;
    _position = Duration.zero;
    positionNotifier.value = Duration.zero;
    _duration = Duration.zero;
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
    positionNotifier.dispose();
    super.dispose();
  }
}
