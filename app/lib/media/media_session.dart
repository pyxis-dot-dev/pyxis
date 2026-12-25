import 'dart:async';

import 'package:flutter/painting.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/media/media_cache.dart';
import 'package:pyxis/media/pyxis_image_provider.dart';
import 'package:pyxis/media/video_controller.dart';
import 'package:pyxis/media/video_thumb_queue.dart';
import 'package:pyxis/platform/pyxis_os.dart';

/// Coordinates all in-memory media state for an unlocked vault session so a
/// single [onVaultLocked] call guarantees:
/// 1. Video playback stops immediately.
/// 2. Queued video thumbnail jobs are cancelled.
/// 3. Bounded RAM byte caches are zero-wiped and cleared.
/// 4. Flutter's decoded `ImageCache` (including live images) is purged.
class MediaSession {
  MediaSession({
    required this.handle,
    MediaMemoryCache? cache,
    this.onVideoThumbReady,
    this.onPlaybackActivity,
  }) : cache = cache ?? MediaMemoryCache() {
    video = PyxisVideoController(
      handle: handle,
      onPlaybackActivity: onPlaybackActivity,
    );
    videoThumbs = VideoThumbQueue(
      generator: (entryId) => isPyxisOs
          ? Future<bool>.value(false)
          : handle.generateVideoThumb(id: entryId),
      onReady: (entryId) {
        this.cache.evict(entryId, thumb: true, full: false);
        onVideoThumbReady?.call(entryId);
      },
    );
  }

  final PyxisHandle handle;
  final MediaMemoryCache cache;
  final void Function(String entryId)? onVideoThumbReady;
  final VoidCallback? onPlaybackActivity;

  late final PyxisVideoController video;
  late final VideoThumbQueue videoThumbs;
  final Map<String, int> _fullVersions = {};

  int fullImageVersion(String entryId) => _fullVersions[entryId] ?? 0;

  /// Evicts [entryId] from Flutter's decoded [ImageCache] and increments its
  /// full-image cache version so subsequent image loads bypass stale bitmaps
  /// (e.g. immediately after stripping EXIF metadata in place).
  void bumpFullImageVersion(String entryId, {int thumbCacheBuster = 0}) {
    final prevFullVer = _fullVersions[entryId] ?? 0;
    try {
      final imageCache = PaintingBinding.instance.imageCache;
      imageCache.evict(
        PyxisImageKey(
          entryId: entryId,
          isThumb: false,
          generation: cache.generation,
          scale: 1.0,
          cacheBuster: prevFullVer,
          maxDecodeDimension: 3072,
        ),
      );
      imageCache.evict(
        PyxisImageKey(
          entryId: entryId,
          isThumb: true,
          generation: cache.generation,
          scale: 1.0,
          cacheBuster: thumbCacheBuster,
        ),
      );
    } catch (_) {}
    _fullVersions[entryId] = prevFullVer + 1;
  }

  PyxisImageProvider thumbnailProvider(String entryId, {int cacheBuster = 0}) {
    return PyxisImageProvider(
      handle: handle,
      cache: cache,
      entryId: entryId,
      isThumb: true,
      cacheBuster: cacheBuster,
    );
  }

  PyxisImageProvider fullImageProvider(
    String entryId, {
    int maxDecodeDimension = 3072,
    int? cacheVersion,
  }) {
    return PyxisImageProvider(
      handle: handle,
      cache: cache,
      entryId: entryId,
      isThumb: false,
      cacheBuster: cacheVersion ?? (_fullVersions[entryId] ?? 0),
      maxDecodeDimension: maxDecodeDimension,
    );
  }

  /// Must be called on every manual lock, idle auto-lock, and background lock.
  Future<void> onVaultLocked() async {
    _fullVersions.clear();
    videoThumbs.cancelAll();
    cache.clearOnLock();
    unawaited(handle.closePdf().catchError((_) {}));
    await video.stopOnLock(forgetResumePoints: true);
  }

  Future<void> dispose() async {
    await onVaultLocked();
    video.dispose();
  }
}

typedef VoidCallback = void Function();
