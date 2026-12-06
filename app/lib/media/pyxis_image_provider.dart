import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/painting.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/media/media_cache.dart';

/// Custom Flutter [ImageProvider] that decrypts images or thumbnails directly
/// from Rust RAM via `flutter_rust_bridge` and caches bytes in [MediaMemoryCache].
///
/// Zero plaintext files ever touch disk; locking the vault increments
/// [MediaMemoryCache.generation] and clears both byte and decoded image caches.
class PyxisImageProvider extends ImageProvider<PyxisImageKey> {
  const PyxisImageProvider({
    required this.handle,
    required this.cache,
    required this.entryId,
    this.isThumb = true,
    this.scale = 1.0,
    this.cacheBuster = 0,
    this.maxDecodeDimension,
  });

  final PyxisHandle handle;
  final MediaMemoryCache cache;
  final String entryId;
  final bool isThumb;
  final double scale;
  final int cacheBuster;
  final int? maxDecodeDimension;

  @override
  Future<PyxisImageKey> obtainKey(ImageConfiguration configuration) {
    return SynchronousFuture<PyxisImageKey>(
      PyxisImageKey(
        entryId: entryId,
        isThumb: isThumb,
        generation: cache.generation,
        scale: scale,
        cacheBuster: cacheBuster,
        maxDecodeDimension: maxDecodeDimension,
      ),
    );
  }

  @override
  ImageStreamCompleter loadImage(
    PyxisImageKey key,
    ImageDecoderCallback decode,
  ) {
    return MultiFrameImageStreamCompleter(
      codec: _loadAsync(key, decode),
      scale: key.scale,
      debugLabel: 'PyxisImage(${key.isThumb ? "thumb" : "full"}:${key.entryId})',
      informationCollector: () => <DiagnosticsNode>[
        DiagnosticsProperty<String>('entryId', key.entryId),
        DiagnosticsProperty<bool>('isThumb', key.isThumb),
      ],
    );
  }

  Future<ui.Codec> _loadAsync(
    PyxisImageKey key,
    ImageDecoderCallback decode,
  ) async {
    if (key.generation != cache.generation) {
      throw StateError('Vault locked before image decode.');
    }
    final bytes = await cache.getOrLoad(
      key.entryId,
      isThumb: key.isThumb,
      loader: () async {
        final media = key.isThumb
            ? await handle.getThumbnail(id: key.entryId)
            : await handle.getImage(id: key.entryId);
        return media.bytes;
      },
    );
    if (key.generation != cache.generation) {
      throw StateError('Vault locked before image decode.');
    }
    final buffer = await ui.ImmutableBuffer.fromUint8List(bytes);
    final maxDim = key.maxDecodeDimension;
    if (maxDim != null && maxDim > 0) {
      return decode(
        buffer,
        getTargetSize: (int intrinsicWidth, int intrinsicHeight) {
          if (intrinsicWidth <= maxDim && intrinsicHeight <= maxDim) {
            return const ui.TargetImageSize();
          }
          if (intrinsicWidth >= intrinsicHeight) {
            return ui.TargetImageSize(width: maxDim);
          }
          return ui.TargetImageSize(height: maxDim);
        },
      );
    }
    return decode(buffer);
  }
}

@immutable
class PyxisImageKey {
  const PyxisImageKey({
    required this.entryId,
    required this.isThumb,
    required this.generation,
    required this.scale,
    required this.cacheBuster,
    this.maxDecodeDimension,
  });

  final String entryId;
  final bool isThumb;
  final int generation;
  final double scale;
  final int cacheBuster;
  final int? maxDecodeDimension;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is PyxisImageKey &&
        other.entryId == entryId &&
        other.isThumb == isThumb &&
        other.generation == generation &&
        other.scale == scale &&
        other.cacheBuster == cacheBuster &&
        other.maxDecodeDimension == maxDecodeDimension;
  }

  @override
  int get hashCode => Object.hash(
    entryId,
    isThumb,
    generation,
    scale,
    cacheBuster,
    maxDecodeDimension,
  );
}
