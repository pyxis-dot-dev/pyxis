import 'dart:async';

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
  }) {
    return PyxisImageProvider(
      handle: handle,
      cache: cache,
      entryId: entryId,
      isThumb: false,
      maxDecodeDimension: maxDecodeDimension,
    );
  }

  /// Must be called on every manual lock, idle auto-lock, and background lock.
  Future<void> onVaultLocked() async {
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
