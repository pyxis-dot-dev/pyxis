import 'dart:async';
import 'dart:ffi' as ffi;
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:media_kit/media_kit.dart';
import 'package:media_kit_video/media_kit_video.dart';
import 'package:pyxis/bridge/api.dart';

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
  bool _streamProtocolAttached = false;
  bool _disposed = false;
  String? _activeEntryId;
  String? _errorMessage;
  bool _isPlaying = false;
  Duration _position = Duration.zero;
  Duration _duration = Duration.zero;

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
  Future<void> ensureReady() async {
    if (_disposed) return;
    if (_player != null) return;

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
    _videoController = VideoController(player);

    _subs.add(
      player.stream.playing.listen((playing) {
        _isPlaying = playing;
        if (playing) onPlaybackActivity?.call();
        notifyListeners();
      }),
    );
    _subs.add(
      player.stream.position.listen((pos) {
        _position = pos;
        if (_isPlaying) onPlaybackActivity?.call();
        notifyListeners();
      }),
    );
    _subs.add(
      player.stream.duration.listen((dur) {
        _duration = dur;
        notifyListeners();
      }),
    );
    _subs.add(
      player.stream.error.listen((err) {
        if (err.isNotEmpty) {
          _errorMessage = err;
          notifyListeners();
        }
      }),
    );

    await _tryAttachMpvStream(player);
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
          // or dereference external files/URLs.
          'demuxer-lavf-o': 'protocol_whitelist=http,tcp',
          'demuxer-max-bytes': '33554432',
          'demuxer-max-back-bytes': '16777216',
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

  /// Returns the explicit `demuxer-lavf-format` value to pin for [fileName],
  /// or `''` to restore auto-probing for other supported containers.
  @visibleForTesting
  static String demuxerFormatForName(String? fileName) {
    if (fileName != null && fileName.toLowerCase().endsWith('.avi')) {
      return 'avi';
    }
    return '';
  }

  /// Opens and plays vault video [entryId].
  Future<void> openEntry(
    String entryId, {
    String? fileName,
    bool autoPlay = true,
  }) async {
    if (_disposed) return;
    await ensureReady();
    if (_disposed || _player == null) return;

    _errorMessage = null;
    _activeEntryId = entryId;
    notifyListeners();

    String uri;
    if (_streamProtocolAttached) {
      uri = 'pyxis://$entryId';
    } else {
      final base = await handle.videoSource();
      if (base == null || base.isEmpty) {
        _errorMessage = 'Video playback source is unavailable.';
        notifyListeners();
        return;
      }
      uri = '$base/$entryId';
    }

    // Load directly via `stop` + `add` (`loadfile`) rather than `player.open`,
    // because media_kit's `open()` writes a temporary playlist file and invokes
    // `loadlist`, which both touches disk AND causes libmpv to reject custom
    // `mpv_stream_cb_add_ro` (`pyxis://`) URLs with `--load-unsafe-playlists`.
    final p = _player!;
    await p.stop();
    await p.pause();
    if (p.platform is NativePlayer) {
      await (p.platform as NativePlayer).setProperty(
        'demuxer-lavf-format',
        demuxerFormatForName(fileName),
      );
    }
    await p.add(Media(uri));
    if (autoPlay) {
      await p.jump(0);
    } else if (p.platform is NativePlayer) {
      await (p.platform as NativePlayer).setProperty('playlist-pos', '0');
    } else {
      await p.jump(0);
      await p.pause();
    }
  }

  Future<void> playOrPause() async {
    await _player?.playOrPause();
  }

  Future<void> seek(Duration position) async {
    await _player?.seek(position);
  }

  Future<void> setVolume(double volume) async {
    await _player?.setVolume(volume.clamp(0.0, 100.0));
  }

  /// Captures the current video frame as in-memory JPEG bytes (no temp files).
  Future<Uint8List?> captureFrameJpeg() async {
    final p = _player;
    if (p == null) return null;
    return p.screenshot(format: 'image/jpeg');
  }

  /// Immediately stops playback and clears active video state on vault lock.
  Future<void> stopOnLock() async {
    _activeEntryId = null;
    _isPlaying = false;
    _position = Duration.zero;
    _duration = Duration.zero;
    _errorMessage = null;
    notifyListeners();
    try {
      final p = _player;
      if (p != null) {
        await p.stop();
        if (p.platform is NativePlayer) {
          await (p.platform as NativePlayer).setProperty(
            'demuxer-lavf-format',
            '',
          );
        }
      }
    } catch (_) {
      // Best-effort stop during lock teardown.
    }
  }

  @override
  void dispose() {
    _disposed = true;
    for (final sub in _subs) {
      unawaited(sub.cancel());
    }
    _subs.clear();
    final p = _player;
    _player = null;
    _videoController = null;
    if (p != null) {
      unawaited(p.dispose());
    }
    super.dispose();
  }
}
