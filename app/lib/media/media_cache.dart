import 'dart:async';
import 'dart:collection';
import 'dart:typed_data';

import 'package:flutter/painting.dart';

/// Bounded in-memory LRU byte cache for decrypted thumbnails and full images.
///
/// Security invariants:
/// - Never writes decrypted bytes to disk.
/// - Tracks a monotonic session [generation] so in-flight FFI decryptions that
///   complete after a vault lock are silently discarded (and zero-wiped).
/// - [clearOnLock] zeroes every cached byte buffer, cancels generation tokens,
///   and clears Flutter's decoded [ImageCache] (including live images).
class MediaMemoryCache {
  MediaMemoryCache({
    this.maxThumbBytes = 32 * 1024 * 1024,
    this.maxFullBytes = 128 * 1024 * 1024,
  });

  final int maxThumbBytes;
  final int maxFullBytes;

  final LinkedHashMap<String, _CacheEntry> _thumbs = LinkedHashMap();
  final LinkedHashMap<String, _CacheEntry> _fulls = LinkedHashMap();
  final Map<String, Future<Uint8List>> _inflight = {};

  int _thumbBytes = 0;
  int _fullBytes = 0;
  int _generation = 0;

  /// At most this many thumbnails load at once. The others wait, and the last
  /// one asked for goes first: it is what the user looks at.
  int? maxThumbLoads;
  final List<Completer<bool>> _waitingThumbs = [];
  int _thumbLoads = 0;

  /// Current session generation (incremented on every [clearOnLock]).
  int get generation => _generation;

  int get currentThumbBytes => _thumbBytes;
  int get currentFullBytes => _fullBytes;
  int get thumbCount => _thumbs.length;
  int get fullCount => _fulls.length;

  /// Returns cached bytes (refreshing LRU recency) or `null` on miss.
  Uint8List? get(String entryId, {required bool isThumb}) {
    final map = isThumb ? _thumbs : _fulls;
    final existing = map.remove(entryId);
    if (existing == null) return null;
    map[entryId] = existing;
    return existing.bytes;
  }

  /// Fetches bytes using [loader], deduplicating concurrent requests for the
  /// same `(entryId, isThumb)` and fencing against vault locks.
  Future<Uint8List> getOrLoad(
    String entryId, {
    required bool isThumb,
    required Future<Uint8List> Function() loader,
  }) {
    final hit = get(entryId, isThumb: isThumb);
    if (hit != null) return Future.value(hit);

    final gen = _generation;
    final key = '${isThumb ? 't' : 'f'}:$gen:$entryId';
    final existing = _inflight[key];
    if (existing != null) return existing;

    final future = () async {
      try {
        final bytes = isThumb
            ? await _whenItsTurn(loader)
            : await loader();
        if (_generation != gen) {
          _wipe(bytes);
          throw StateError('Vault locked while loading media.');
        }
        put(entryId, bytes, isThumb: isThumb);
        return bytes;
      } finally {
        _inflight.remove(key);
      }
    }();

    _inflight[key] = future;
    return future;
  }

  Future<Uint8List> _whenItsTurn(Future<Uint8List> Function() loader) async {
    final most = maxThumbLoads;
    if (most != null && _thumbLoads >= most) {
      final turn = Completer<bool>();
      _waitingThumbs.add(turn);
      if (!await turn.future) {
        throw StateError('Vault locked while loading media.');
      }
    } else {
      _thumbLoads++;
    }
    try {
      return await loader();
    } finally {
      // Whoever goes next takes over the place.
      if (_waitingThumbs.isNotEmpty) {
        _waitingThumbs.removeLast().complete(true);
      } else {
        _thumbLoads--;
      }
    }
  }

  /// Inserts [bytes] into the bounded LRU cache, evicting oldest entries until
  /// within budget. Entries larger than the total budget are not retained.
  void put(String entryId, Uint8List bytes, {required bool isThumb}) {
    final budget = isThumb ? maxThumbBytes : maxFullBytes;
    final map = isThumb ? _thumbs : _fulls;

    final prev = map.remove(entryId);
    if (prev != null) {
      _adjustBytes(isThumb: isThumb, delta: -prev.bytes.length);
      _wipe(prev.bytes);
    }

    if (bytes.length > budget) {
      return;
    }

    map[entryId] = _CacheEntry(bytes);
    _adjustBytes(isThumb: isThumb, delta: bytes.length);

    while ((isThumb ? _thumbBytes : _fullBytes) > budget && map.isNotEmpty) {
      final oldestKey = map.keys.first;
      final removed = map.remove(oldestKey);
      if (removed != null) {
        _adjustBytes(isThumb: isThumb, delta: -removed.bytes.length);
        _wipe(removed.bytes);
      }
    }
  }

  /// Removes a single entry (e.g. after delete or video thumbnail regeneration).
  void evict(String entryId, {bool thumb = true, bool full = true}) {
    if (thumb) {
      final removed = _thumbs.remove(entryId);
      if (removed != null) {
        _thumbBytes -= removed.bytes.length;
        _wipe(removed.bytes);
      }
    }
    if (full) {
      final removed = _fulls.remove(entryId);
      if (removed != null) {
        _fullBytes -= removed.bytes.length;
        _wipe(removed.bytes);
      }
    }
  }

  /// Immediately clears every cached buffer (best-effort zeroing), invalidates
  /// any in-flight loads, and purges Flutter's decoded [ImageCache].
  void clearOnLock({bool clearFlutterImageCache = true}) {
    _generation++;
    _inflight.clear();
    for (final turn in _waitingThumbs) {
      turn.complete(false);
    }
    _waitingThumbs.clear();
    for (final entry in _thumbs.values) {
      _wipe(entry.bytes);
    }
    _thumbs.clear();
    _thumbBytes = 0;

    for (final entry in _fulls.values) {
      _wipe(entry.bytes);
    }
    _fulls.clear();
    _fullBytes = 0;

    if (clearFlutterImageCache) {
      try {
        final imageCache = PaintingBinding.instance.imageCache;
        imageCache.clear();
        imageCache.clearLiveImages();
      } catch (_) {
        // PaintingBinding may not be initialized in pure Dart unit tests.
      }
    }
  }

  void _adjustBytes({required bool isThumb, required int delta}) {
    if (isThumb) {
      _thumbBytes += delta;
    } else {
      _fullBytes += delta;
    }
  }

  static void _wipe(Uint8List bytes) {
    bytes.fillRange(0, bytes.length, 0);
  }
}

class _CacheEntry {
  _CacheEntry(this.bytes);
  final Uint8List bytes;
}
