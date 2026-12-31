import 'dart:async';

import 'package:flutter/foundation.dart' show TargetPlatform, Uint8List, defaultTargetPlatform;
import 'package:flutter/painting.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/media/media_cache.dart';
import 'package:pyxis/media/picture_preview.dart';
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
      onReady: _onPreviewReady,
    );
    pictureThumbs = VideoThumbQueue(
      generator: _makePicturePreview,
      onReady: _onPreviewReady,
    );
  }

  void _onPreviewReady(String entryId) {
    cache.evict(entryId, thumb: true, full: false);
    onVideoThumbReady?.call(entryId);
  }

  /// If [error] says that Rust has no decoder for a picture: makes the preview
  /// with the one that Android has.
  void onPicturePreviewFailed(String entryId, Object error) {
    if (defaultTargetPlatform == TargetPlatform.android &&
        error is FfiError &&
        error.code == 'unsupported-media') {
      pictureThumbs.enqueue(entryId);
    }
  }

  Future<bool> _makePicturePreview(String entryId) async {
    final generation = cache.generation;
    final picture = (await handle.getImage(id: entryId)).bytes;
    Uint8List? preview;
    try {
      if (generation != cache.generation) return false;
      preview = await makePicturePreview(picture);
      if (generation != cache.generation) return false;
      await handle.savePictureThumb(id: entryId, bytes: preview);
      return true;
    } finally {
      picture.fillRange(0, picture.length, 0);
      preview?.fillRange(0, preview.length, 0);
    }
  }

  final PyxisHandle handle;
  final MediaMemoryCache cache;
  final void Function(String entryId)? onVideoThumbReady;
  final VoidCallback? onPlaybackActivity;

  late final PyxisVideoController video;
  late final VideoThumbQueue videoThumbs;

  /// Pictures that only the device can decode: HEIC and AVIF.
  late final VideoThumbQueue pictureThumbs;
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
    pictureThumbs.cancelAll();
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
