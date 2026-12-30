import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/viewer/gallery_view.dart';
import 'package:pyxis/features/viewer/marquee.dart';
import 'package:pyxis/features/viewer/photo_viewer.dart';
import 'package:pyxis/features/viewer/slideshow_controller.dart';
import 'package:pyxis/media/media_problem.dart';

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

    test('a picture that cannot be shown says why if that is known', () {
      final damaged = PyxisUiError(code: 'damaged', message: 'Bad.');
      for (final (error, name, says) in [
        (Exception('codec'), 'a.avif', contains('Android 12')),
        (Exception('codec'), 'IMG_1.HEIC', contains('Android 9')),
        (Exception('codec'), 'a.jpg', 'Could not display a.jpg'),
        (damaged, 'a.avif', 'Could not display a.avif'),
        (PyxisUiError(code: 'unreachable', message: 'Gone.'), 'a.avif', 'Gone.'),
      ]) {
        expect(describePictureProblem(error, name), says);
      }
      debugDefaultTargetPlatformOverride = TargetPlatform.linux;
      expect(describePictureProblem(Exception('codec'), 'IMG_1.HEIC'), contains('FFmpeg'));
      expect(
        describePictureProblem(
          const FfiError(code: 'unsupported-media', message: 'no ffmpeg', hint: '', detail: ''),
          'IMG_1.HEIC',
        ),
        contains('FFmpeg'),
      );
      debugDefaultTargetPlatformOverride = null;
    });

    test('SlideshowController advances, loops, shuffles without immediate repeat, and notifies playing', () {
      var playingState = false;
      final ctrl = SlideshowController(
        itemCount: 3,
        initialIndex: 0,
        onPlayingChanged: (p) => playingState = p,
        random: Random(42),
      );
      addTearDown(ctrl.dispose);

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
      // Advance through one full shuffled cycle -> never repeats immediately on wrap.
      ctrl.next();
      ctrl.next();
      final lastBeforeWrap = ctrl.currentIndex;
      ctrl.next();
      expect(ctrl.currentIndex, isNot(lastBeforeWrap));

      ctrl.pause();
      expect(ctrl.isPlaying, isFalse);
      expect(playingState, isFalse);
    });

    test('stepGalleryColumnsForPinch steps between 1 and 5 columns cleanly', () {
      // Pinching in (ratio <= 0.80) adds columns up to 5.
      expect(stepGalleryColumnsForPinch(currentCols: 1, ratio: 0.75), 2);
      expect(stepGalleryColumnsForPinch(currentCols: 4, ratio: 0.75), 5);
      expect(stepGalleryColumnsForPinch(currentCols: 5, ratio: 0.50), isNull);

      // Pinching out (ratio >= 1.24) removes columns down to 1.
      expect(stepGalleryColumnsForPinch(currentCols: 5, ratio: 1.30), 4);
      expect(stepGalleryColumnsForPinch(currentCols: 2, ratio: 1.30), 1);
      expect(stepGalleryColumnsForPinch(currentCols: 1, ratio: 1.80), isNull);

      // Small movements inside the deadzone do not jitter columns.
      expect(stepGalleryColumnsForPinch(currentCols: 3, ratio: 1.05), isNull);
      expect(stepGalleryColumnsForPinch(currentCols: 3, ratio: 0.92), isNull);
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
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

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
      await tester.pump();
      expect(opened?.id, images.first.id);
    });

    testWidgets('PhotoViewerScreen navigates with keyboard, toggles slideshow, and pops on vault lock', (
      tester,
    ) async {
      final backend = FakePyxisBackend(initialEntries: images);
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: Builder(
            builder: (ctx) => Scaffold(
              body: Center(
                child: ElevatedButton(
                  onPressed: () {
                    Navigator.of(ctx).push(
                      MaterialPageRoute<void>(
                        builder: (_) =>
                            PhotoViewerScreen(app: app, images: images, initialIndex: 0),
                      ),
                    );
                  },
                  child: const Text('OPEN_PHOTO'),
                ),
              ),
            ),
          ),
        ),
      );
      await tester.pump();
      await tester.tap(find.text('OPEN_PHOTO'));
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

      // Two-finger pinch-out zooms the active photo cleanly past 100%.
      expect(find.textContaining('100%'), findsOneWidget);
      final center = tester.getCenter(find.byType(PageView));
      final g1 = await tester.startGesture(center + const Offset(-40, 0));
      final g2 = await tester.startGesture(center + const Offset(40, 0));
      await tester.pump();
      await g1.moveBy(const Offset(-80, 0));
      await g2.moveBy(const Offset(80, 0));
      await tester.pump();
      await g1.up();
      await g2.up();
      await tester.pumpAndSettle();
      expect(find.textContaining('100%'), findsNothing);

      // Locking the vault immediately dismisses PhotoViewerScreen.
      await app.lockVault();
      await tester.pumpAndSettle();
      expect(find.text('OPEN_PHOTO'), findsOneWidget);
    });

    testWidgets('VaultGalleryView pinch zoom adjusts thumbnail columns from 1 to 5', (tester) async {
      final backend = FakePyxisBackend(initialEntries: images);
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      browser.setGridColumns(3);
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: Scaffold(
            body: ListenableBuilder(
              listenable: browser,
              builder: (_, _) => VaultGalleryView(
                app: app,
                browser: browser,
                items: browser.visibleItems,
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final center = tester.getCenter(find.byType(VaultGalleryView));

      // Pinch IN (fingers move closer) -> more columns (3 -> 4 -> 5).
      final f1 = await tester.startGesture(center + const Offset(-160, 0));
      final f2 = await tester.startGesture(center + const Offset(160, 0));
      await tester.pump();
      await f1.moveBy(const Offset(60, 0));
      await f2.moveBy(const Offset(-60, 0));
      await tester.pump();
      expect(browser.gridColumns, 4);
      await f1.moveBy(const Offset(55, 0));
      await f2.moveBy(const Offset(-55, 0));
      await tester.pump();
      expect(browser.gridColumns, 5);
      await f1.up();
      await f2.up();
      await tester.pump(const Duration(seconds: 1));

      // Pinch OUT (fingers spread apart) -> fewer columns (5 -> 4 -> ... -> 1).
      final o1 = await tester.startGesture(center + const Offset(-30, 0));
      final o2 = await tester.startGesture(center + const Offset(30, 0));
      await tester.pump();
      for (var step = 0; step < 6; step++) {
        await o1.moveBy(const Offset(-40, 0));
        await o2.moveBy(const Offset(40, 0));
        await tester.pump();
      }
      expect(browser.gridColumns, 1);
      await o1.up();
      await o2.up();
      await tester.pump(const Duration(seconds: 1));
    });

    testWidgets('mobile PhotoViewerScreen hides prev/next arrows and zoom buttons in favor of touch gestures', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final backend = FakePyxisBackend(initialEntries: images);
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: PhotoViewerScreen(app: app, images: images, initialIndex: 0),
        ),
      );
      await tester.pumpAndSettle();

      // Clunky desktop-only buttons are omitted on phone viewports.
      expect(find.byTooltip('Previous'), findsNothing);
      expect(find.byTooltip('Next'), findsNothing);
      expect(find.text('Fit'), findsNothing);
      expect(find.text('−'), findsNothing);
      expect(find.text('+'), findsNothing);

      // Compact slideshow control and swipe navigation remain available.
      expect(find.byTooltip('Slideshow'), findsOneWidget);
      await tester.drag(find.byType(PageView), const Offset(-300, 0));
      await tester.pumpAndSettle();
      expect(find.textContaining('2 / 2'), findsOneWidget);
    });
  });
}
