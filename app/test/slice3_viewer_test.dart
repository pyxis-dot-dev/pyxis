import 'dart:math';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/viewer/gallery_view.dart';
import 'package:pyxis/features/viewer/marquee.dart';
import 'package:pyxis/features/viewer/photo_viewer.dart';
import 'package:pyxis/features/viewer/slideshow_controller.dart';

import 'fake_backend.dart';

void main() {
  group('Slice 3 pure logic (Marquee & Slideshow)', () {
    test('marquee geometry and hit-testing select intersecting tiles accurately', () {
      final rect = marqueeRectFromPoints(const Offset(100, 100), const Offset(20, 30));
      expect(rect, const Rect.fromLTRB(20, 30, 100, 100));
      expect(marqueePassedThreshold(Offset.zero, const Offset(2, 2)), isFalse);
      expect(marqueePassedThreshold(Offset.zero, const Offset(10, 0)), isTrue);

      final bounds = {
        'a': const Rect.fromLTWH(0, 0, 50, 50),
        'b': const Rect.fromLTWH(80, 80, 50, 50),
        'c': const Rect.fromLTWH(200, 200, 50, 50),
      };
      final hits = intersectingMarqueeKeys(rect, bounds);
      expect(hits, {'a', 'b'});

      expect(
        combineMarqueeSelection(
          baseSelection: {'c'},
          hits: hits,
          additive: false,
        ),
        {'a', 'b'},
      );
      expect(
        combineMarqueeSelection(
          baseSelection: {'c'},
          hits: hits,
          additive: true,
        ),
        {'a', 'b', 'c'},
      );
    });

    test('SlideshowController advances, loops, shuffles without immediate repeat, and notifies playing', () {
      var playingState = false;
      final ctrl = SlideshowController(
        itemCount: 3,
        initialIndex: 0,
        onPlayingChanged: (p) => playingState = p,
        random: Random(42),
      );
      expect(ctrl.currentIndex, 0);
      ctrl.next();
      expect(ctrl.currentIndex, 1);
      ctrl.next();
      expect(ctrl.currentIndex, 2);
      ctrl.next(); // wraps
      expect(ctrl.currentIndex, 0);
      ctrl.previous();
      expect(ctrl.currentIndex, 2);

      ctrl.play();
      expect(ctrl.isPlaying, isTrue);
      expect(playingState, isTrue);

      ctrl.toggleShuffle();
      expect(ctrl.shuffle, isTrue);
      final beforeWrap = ctrl.currentIndex;
      // Advance through one full shuffled cycle -> never repeats immediately on wrap.
      ctrl.next();
      ctrl.next();
      final lastBeforeWrap = ctrl.currentIndex;
      ctrl.next();
      expect(ctrl.currentIndex, isNot(lastBeforeWrap));
      expect(beforeWrap, isNotNull);

      ctrl.pause();
      expect(ctrl.isPlaying, isFalse);
      expect(playingState, isFalse);
      ctrl.dispose();
    });
  });

  group('Slice 3 widget tests (GalleryView & PhotoViewerScreen)', () {
    final images = [
      FfiEntryInfo(
        id: '11111111111111111111111111111111',
        name: 'sunset.jpg',
        size: BigInt.from(1500),
        kind: 'image',
        tags: const ['Nature'],
      ),
      FfiEntryInfo(
        id: '22222222222222222222222222222222',
        name: 'mountain.jpg',
        size: BigInt.from(2500),
        kind: 'image',
        tags: const [],
      ),
    ];

    testWidgets('VaultGalleryView renders tiles and opens tapped image', (tester) async {
      final backend = FakePyxisBackend(initialEntries: images);
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);

      FfiEntryInfo? opened;
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: Scaffold(
            body: VaultGalleryView(
              app: app,
              browser: browser,
              items: browser.visibleItems,
              onOpenImage: (e) => opened = e,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('sunset.jpg'), findsOneWidget);
      expect(find.text('mountain.jpg'), findsOneWidget);

      await tester.tap(find.text('sunset.jpg'));
      await tester.pumpAndSettle();
      expect(opened?.id, images.first.id);

      browser.dispose();
      app.dispose();
    });

    testWidgets('PhotoViewerScreen navigates with keyboard and toggles slideshow', (tester) async {
      final backend = FakePyxisBackend(initialEntries: images);
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: PhotoViewerScreen(app: app, images: images, initialIndex: 0),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('sunset.jpg'), findsWidgets);
      expect(find.textContaining('1 / 2'), findsOneWidget);

      await tester.sendKeyEvent(LogicalKeyboardKey.arrowRight);
      await tester.pumpAndSettle();
      expect(find.text('mountain.jpg'), findsWidgets);
      expect(find.textContaining('2 / 2'), findsOneWidget);

      await tester.tap(find.text('Slideshow'));
      await tester.pump();
      expect(find.text('Pause slideshow'), findsOneWidget);

      await tester.tap(find.text('Pause slideshow'));
      await tester.pump();
      expect(find.text('Slideshow'), findsOneWidget);

      // Dragging PageView right-to-left or left-to-right swipes smoothly between photos.
      await tester.drag(find.byType(PageView), const Offset(500, 0));
      await tester.pumpAndSettle();
      expect(find.textContaining('1 / 2'), findsOneWidget);

      app.dispose();
    });
  });
}
