import 'dart:typed_data';
import 'dart:ui' as ui;

/// A small PNG of a picture, decoded by the device. Rust makes it smaller
/// still, and keeps it. Throws if the device can't decode the picture.
Future<Uint8List> makePicturePreview(Uint8List picture, {int maxSide = 320}) async {
  final buffer = await ui.ImmutableBuffer.fromUint8List(picture);
  // Disposes of the buffer.
  final codec = await ui.instantiateImageCodecWithSize(
    buffer,
    getTargetSize: (width, height) => switch ((width, height)) {
      _ when width <= maxSide && height <= maxSide => const ui.TargetImageSize(),
      _ when width >= height => ui.TargetImageSize(width: maxSide),
      _ => ui.TargetImageSize(height: maxSide),
    },
  );
  try {
    final image = (await codec.getNextFrame()).image;
    try {
      final png = await image.toByteData(format: ui.ImageByteFormat.png);
      return png!.buffer.asUint8List();
    } finally {
      image.dispose();
    }
  } finally {
    codec.dispose();
  }
}
