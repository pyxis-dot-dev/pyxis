import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:flutter_test/flutter_test.dart';
import 'package:pyxis/media/picture_preview.dart';

Future<Uint8List> _png(int width, int height) async {
  final recorder = ui.PictureRecorder();
  ui.Canvas(recorder).drawPaint(ui.Paint()..color = const ui.Color(0xFF00AA55));
  final image = await recorder.endRecording().toImage(width, height);
  final data = await image.toByteData(format: ui.ImageByteFormat.png);
  image.dispose();
  return data!.buffer.asUint8List();
}

Future<(int, int)> _size(Uint8List png) async {
  final codec = await ui.instantiateImageCodec(png);
  final image = (await codec.getNextFrame()).image;
  final size = (image.width, image.height);
  image.dispose();
  codec.dispose();
  return size;
}

void main() {
  testWidgets('a preview is small and keeps the shape of the picture', (tester) async {
    await tester.runAsync(() async {
      for (final (width, height, small) in [
        (1000, 500, (320, 160)),
        (500, 1000, (160, 320)),
        (40, 30, (40, 30)),
      ]) {
        expect(await _size(await makePicturePreview(await _png(width, height))), small);
      }
    });
  });

  testWidgets('what the device cannot decode is an error', (tester) async {
    await tester.runAsync(() async {
      await expectLater(makePicturePreview(Uint8List.fromList(List.filled(64, 7))), throwsA(anything));
    });
  });
}
