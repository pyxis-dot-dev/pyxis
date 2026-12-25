import 'dart:math';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/player/video_player_panels.dart';
import 'package:pyxis/features/player/video_player_screen.dart';
import 'package:pyxis/media/video_controller.dart';
import 'package:pyxis/media/video_playlist.dart';

import 'fake_backend.dart';

FfiEntryInfo _video(String letter, String name) => FfiEntryInfo(
  id: letter * 32,
  name: name,
  size: BigInt.from(4 * 1024 * 1024),
  kind: 'video',
  tags: const [],
);

void main() {
  group('VideoPlaylist', () {
    test('walks in order and stops at the ends without repeat', () {
      final pl = VideoPlaylist(length: 3, initialIndex: 0);
      expect(pl.previousIndex, isNull);
      expect(pl.nextIndex, 1);
      pl.jumpTo(2);
      expect(pl.nextIndex, isNull);
      expect(pl.previousIndex, 1);
      expect(pl.indexAfterCompletion, isNull);
    });

    test('repeat all wraps both ways; repeat one replays on completion', () {
      final pl = VideoPlaylist(length: 3, initialIndex: 2)..cycleRepeat();
      expect(pl.repeat, VideoRepeatMode.all);
      expect(pl.nextIndex, 0);
      pl.jumpTo(0);
      expect(pl.previousIndex, 2);

      pl.cycleRepeat();
      expect(pl.repeat, VideoRepeatMode.one);
      expect(pl.indexAfterCompletion, 0);
      // An explicit Next still moves on in repeat-one.
      expect(pl.nextIndex, 1);

      pl.cycleRepeat();
      expect(pl.repeat, VideoRepeatMode.off);
    });

    test('shuffle starts at the current item and visits every item once', () {
      final pl = VideoPlaylist(length: 6, initialIndex: 3, random: Random(7))
        ..setShuffle(true);
      final order = pl.order;
      expect(order.first, 3);
      expect(order.toSet(), {0, 1, 2, 3, 4, 5});

      final visited = [pl.index];
      for (int? n = pl.nextIndex; n != null; n = pl.nextIndex) {
        pl.jumpTo(n);
        visited.add(n);
      }
      expect(visited, order);
      // Previous walks the same shuffled order back.
      expect(pl.previousIndex, order[order.length - 2]);

      pl.setShuffle(false);
      expect(pl.order, [0, 1, 2, 3, 4, 5]);
    });

    test('a single video has no next or previous', () {
      final pl = VideoPlaylist(length: 1)..setRepeat(VideoRepeatMode.all);
      expect(pl.nextIndex, isNull);
      expect(pl.previousIndex, isNull);
    });
  });

  group('PyxisVideoController helpers', () {
    test('resume points skip barely-started and finished videos', () {
      const min = Duration(minutes: 10);
      expect(
        PyxisVideoController.resumePointToKeep(
          const Duration(seconds: 3),
          min,
        ),
        isNull,
      );
      expect(
        PyxisVideoController.resumePointToKeep(
          const Duration(minutes: 9, seconds: 55),
          min,
        ),
        isNull,
      );
      expect(
        PyxisVideoController.resumePointToKeep(
          const Duration(minutes: 4),
          min,
        ),
        const Duration(minutes: 4),
      );
      // Unknown duration still resumes.
      expect(
        PyxisVideoController.resumePointToKeep(
          const Duration(minutes: 4),
          Duration.zero,
        ),
        const Duration(minutes: 4),
      );
    });

    test('mpv time values and track ids', () {
      expect(
        PyxisVideoController.mpvSeconds(
          const Duration(minutes: 1, milliseconds: 250),
        ),
        '60.250',
      );
      expect(PyxisVideoController.isSelectableTrackId('auto'), isFalse);
      expect(PyxisVideoController.isSelectableTrackId('no'), isFalse);
      expect(PyxisVideoController.isSelectableTrackId('2'), isTrue);
    });

    test('formatRate trims trailing zeros', () {
      expect(formatRate(1.0), '1×');
      expect(formatRate(1.5), '1.5×');
      expect(formatRate(0.25), '0.25×');
    });
  });

  group('VideoPlayerScreen', () {
    late FakePyxisBackend backend;
    late PyxisAppController app;
    final videos = [
      _video('a', 'one.mp4'),
      _video('b', 'two.mp4'),
      _video('c', 'three.mp4'),
    ];

    Future<void> openPlayer(WidgetTester tester, {int index = 0}) async {
      backend = FakePyxisBackend(initialEntries: videos);
      app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: VideoPlayerScreen(
            app: app,
            entry: videos[index],
            videos: videos,
            initialIndex: index,
          ),
        ),
      );
      await tester.pumpAndSettle();
    }

    testWidgets('playlist panel lists every video and jumps to one', (
      tester,
    ) async {
      await openPlayer(tester);
      expect(find.textContaining('1 / 3'), findsOneWidget);

      await tester.tap(find.byTooltip('Playlist (Q)'));
      await tester.pumpAndSettle();
      expect(find.text('Playlist'), findsOneWidget);
      expect(find.text('1 of 3'), findsOneWidget);

      await tester.tap(find.text('three.mp4'));
      await tester.pumpAndSettle();
      expect(find.textContaining('3 / 3'), findsOneWidget);
      expect(find.byTooltip('Next video (N)'), findsOneWidget);
      // At the end without repeat, Next is disabled.
      final next = tester.widget<IconButton>(
        find.ancestor(
          of: find.byTooltip('Next video (N)'),
          matching: find.byType(IconButton),
        ),
      );
      expect(next.onPressed, isNull);
    });

    testWidgets('settings panel changes speed, and keys drive the player', (
      tester,
    ) async {
      await openPlayer(tester);

      await tester.tap(find.byTooltip('Settings'));
      await tester.pumpAndSettle();
      expect(find.text('Playback speed'), findsOneWidget);
      await tester.tap(find.widgetWithText(ChoiceChip, '1.5×'));
      await tester.pump();
      expect(find.text('Speed 1.5×'), findsOneWidget);

      // Esc closes the panel before it would leave the player.
      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await tester.pumpAndSettle();
      expect(find.text('Playback speed'), findsNothing);
      expect(find.byType(VideoPlayerScreen), findsOneWidget);

      // `]` steps the speed up from 1.5× to 1.75×.
      await tester.sendKeyEvent(LogicalKeyboardKey.bracketRight);
      await tester.pump();
      expect(find.text('Speed 1.75×'), findsOneWidget);
      await tester.sendKeyEvent(LogicalKeyboardKey.backspace);
      await tester.pump();
      expect(find.text('Speed 1×'), findsOneWidget);

      await tester.sendKeyEvent(LogicalKeyboardKey.keyR);
      await tester.pump();
      expect(find.byTooltip('Repeat all (R)'), findsOneWidget);
      await tester.sendKeyEvent(LogicalKeyboardKey.keyS);
      await tester.pump();
      expect(find.byTooltip('Shuffle on (S)'), findsOneWidget);

      await tester.sendKeyEvent(LogicalKeyboardKey.keyM);
      await tester.pump();
      expect(find.byTooltip('Unmute (M)'), findsOneWidget);

      await tester.sendKeyEvent(LogicalKeyboardKey.keyN);
      await tester.pumpAndSettle();
      expect(find.textContaining('1 / 3'), findsNothing);

      await tester.sendKeyEvent(LogicalKeyboardKey.keyH);
      await tester.pumpAndSettle();
      expect(find.text('Keyboard shortcuts'), findsOneWidget);
      await tester.tap(find.byTooltip('Close panel'));
      await tester.pumpAndSettle();
      expect(find.text('Keyboard shortcuts'), findsNothing);

      // Drain the OSD timers.
      await tester.pump(const Duration(seconds: 5));
    });
  });
}
