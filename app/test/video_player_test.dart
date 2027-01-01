import 'dart:math';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/player/video_player_panels.dart';
import 'package:pyxis/features/player/video_player_screen.dart';
import 'package:pyxis/media/background_video_thumbnailer.dart';
import 'package:pyxis/media/media_session.dart';
import 'package:pyxis/media/video_controller.dart';
import 'package:pyxis/media/video_playlist.dart';

import 'fake_backend.dart';

class _StubHandle implements PyxisHandle {
  @override
  Future<void> closePdf({String? docToken}) async {}

  @override
  dynamic noSuchMethod(Invocation invocation) => null;
}

class _NoopThumbnailer implements VideoThumbnailer {
  @override
  Future<bool> generate(String entryId, {String? entryName}) async => false;

  @override
  Future<void> cancelAndStop() async {}

  @override
  Future<void> dispose() async {}
}

class _FakeVideoController extends PyxisVideoController {
  _FakeVideoController(PyxisHandle handle) : super(handle: handle);

  String? _fakeActiveEntryId;
  int? _fakeWidth;
  int? _fakeHeight;
  Duration _fakePosition = Duration.zero;
  int captureCalls = 0;
  final List<Uint8List> returnedBuffers = [];

  @override
  String? get activeEntryId => _fakeActiveEntryId;

  @override
  int? get videoWidth => _fakeWidth;

  @override
  int? get videoHeight => _fakeHeight;

  @override
  Duration get position => _fakePosition;

  @override
  Future<void> openEntry(
    String entryId, {
    String? fileName,
    bool autoPlay = true,
    Duration? startAt,
    String? discPath,
  }) async {
    _fakeActiveEntryId = entryId;
    _fakePosition = Duration.zero;
    _fakeWidth = null;
    _fakeHeight = null;
    positionNotifier.value = Duration.zero;
    notifyListeners();
  }

  void emitProgress({
    required Duration position,
    int? width,
    int? height,
  }) {
    _fakePosition = position;
    if (width != null) _fakeWidth = width;
    if (height != null) _fakeHeight = height;
    positionNotifier.value = position;
    notifyListeners();
  }

  @override
  Future<Uint8List?> captureFrameJpeg() async {
    captureCalls++;
    final buf = Uint8List.fromList([0xFF, 0xD8, 0xFF, 0xE0, 0x12, 0x34, 0xFF, 0xD9]);
    returnedBuffers.add(buf);
    return buf;
  }

  @override
  Future<void> stopOnLock({bool forgetResumePoints = false}) async {
    _fakeActiveEntryId = null;
  }
}

class _RecordingThumbBackend extends FakePyxisBackend {
  _RecordingThumbBackend({super.initialEntries});

  final List<(String, List<int>)> savedThumbs = [];
  final Map<String, List<int>> existingThumbs = {};
  final List<Uint8List> returnedThumbProbes = [];

  @override
  Future<MediaBytes> getThumbnail(String id) async {
    final existing = existingThumbs[id];
    if (existing != null) {
      final copy = Uint8List.fromList(existing);
      returnedThumbProbes.add(copy);
      return MediaBytes(bytes: copy, mime: 'image/jpeg');
    }
    return MediaBytes(bytes: Uint8List(0), mime: 'image/jpeg');
  }

  @override
  Future<void> saveVideoThumb(String id, Uint8List bytes) async {
    savedThumbs.add((id, List<int>.from(bytes)));
  }
}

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

    testWidgets('pauses videoThumbs while open and resumes on dispose', (
      tester,
    ) async {
      final thumbBackend = _RecordingThumbBackend(initialEntries: videos);
      final handle = _StubHandle();
      final fakeVideo = _FakeVideoController(handle);
      final generated = <String>[];
      late final PyxisAppController playerApp;
      final session = MediaSession(
        handle: handle,
        videoController: fakeVideo,
        backgroundThumbnailer: _NoopThumbnailer(),
        canGenerateVideoThumb: (id) =>
            playerApp.videoThumbEntryNameIfEligible(id),
        primaryVideoThumbGenerator: (id) async {
          generated.add(id);
          return true;
        },
      );
      playerApp = PyxisAppController(thumbBackend, mediaSession: session);
      await playerApp.pickExistingVault();
      await playerApp.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        playerApp.dispose();
        await thumbBackend.shutdown();
      });

      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: VideoPlayerScreen(
            app: playerApp,
            entry: videos[0],
            videos: videos,
            initialIndex: 0,
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Queue is paused while the player is open.
      expect(session.videoThumbs.isPaused, isTrue);
      session.videoThumbs.enqueue(videos[1].id);
      await tester.pump();
      expect(generated, isEmpty);
      expect(session.videoThumbs.pendingCount, 1);

      // Closing the player resumes the queue and drains queued IDs.
      await tester.pumpWidget(const MaterialApp(home: SizedBox.shrink()));
      await tester.pumpAndSettle();

      expect(session.videoThumbs.isPaused, isFalse);
      expect(generated, [videos[1].id]);
    });

    testWidgets('silently auto-captures missing thumbnail once past 2s, wipes buffer, and skips duplicates', (
      tester,
    ) async {
      final thumbBackend = _RecordingThumbBackend(initialEntries: videos);
      final handle = _StubHandle();
      final fakeVideo = _FakeVideoController(handle);
      final session = MediaSession(
        handle: handle,
        videoController: fakeVideo,
        backgroundThumbnailer: _NoopThumbnailer(),
        primaryVideoThumbGenerator: (_) async => false,
      );
      final playerApp = PyxisAppController(thumbBackend, mediaSession: session);
      await playerApp.pickExistingVault();
      await playerApp.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        playerApp.dispose();
        await thumbBackend.shutdown();
      });

      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: VideoPlayerScreen(
            app: playerApp,
            entry: videos[0],
            videos: videos,
            initialIndex: 0,
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Below 2 seconds -> no auto-capture.
      fakeVideo.emitProgress(
        position: const Duration(milliseconds: 1900),
        width: 1280,
        height: 720,
      );
      await tester.pump();
      expect(thumbBackend.savedThumbs, isEmpty);

      // Past 2s but zero width -> no auto-capture.
      fakeVideo.emitProgress(
        position: const Duration(seconds: 3),
        width: 0,
        height: 0,
      );
      await tester.pump();
      expect(thumbBackend.savedThumbs, isEmpty);

      // Past 2s with valid width -> captures silently once.
      fakeVideo.emitProgress(
        position: const Duration(seconds: 2),
        width: 1280,
        height: 720,
      );
      await tester.pumpAndSettle();

      expect(fakeVideo.captureCalls, 1);
      expect(thumbBackend.savedThumbs.length, 1);
      expect(thumbBackend.savedThumbs.single.$1, videos[0].id);
      expect(thumbBackend.savedThumbs.single.$2, [
        0xFF,
        0xD8,
        0xFF,
        0xE0,
        0x12,
        0x34,
        0xFF,
        0xD9,
      ]);
      // Screenshot buffer was zero-filled in RAM.
      expect(
        fakeVideo.returnedBuffers.single.every((b) => b == 0),
        isTrue,
      );
      expect(playerApp.thumbVersion(videos[0].id), 1);
      // No status banner / snackbar spam.
      expect(find.text('Saved current frame as thumbnail.'), findsNothing);

      // Further ticks do not re-capture.
      fakeVideo.emitProgress(
        position: const Duration(seconds: 8),
        width: 1280,
        height: 720,
      );
      await tester.pumpAndSettle();
      expect(fakeVideo.captureCalls, 1);

      // Reopening the same video in the same session still skips auto-capture.
      await tester.pumpWidget(const MaterialApp(home: SizedBox.shrink()));
      await tester.pumpAndSettle();
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: VideoPlayerScreen(
            app: playerApp,
            entry: videos[0],
            videos: videos,
            initialIndex: 0,
          ),
        ),
      );
      await tester.pumpAndSettle();
      fakeVideo.emitProgress(
        position: const Duration(seconds: 4),
        width: 1280,
        height: 720,
      );
      await tester.pumpAndSettle();
      expect(fakeVideo.captureCalls, 1);
    });

    testWidgets('skips auto-capture when thumbnail exists, on read-only/remote vaults, and on disc videos', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);

      // 1. Existing stored thumbnail: skips capture and zero-fills probe bytes.
      final existingBackend = _RecordingThumbBackend(initialEntries: videos)
        ..existingThumbs[videos[0].id] = [0xFF, 0xD8, 0x01, 0x02];
      final handle1 = _StubHandle();
      final video1 = _FakeVideoController(handle1);
      final session1 = MediaSession(
        handle: handle1,
        videoController: video1,
        backgroundThumbnailer: _NoopThumbnailer(),
        primaryVideoThumbGenerator: (_) async => false,
      );
      final app1 = PyxisAppController(existingBackend, mediaSession: session1);
      await app1.pickExistingVault();
      await app1.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app1.dispose();
        await existingBackend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: VideoPlayerScreen(app: app1, entry: videos[0]),
        ),
      );
      await tester.pumpAndSettle();
      video1.emitProgress(
        position: const Duration(seconds: 3),
        width: 1280,
        height: 720,
      );
      await tester.pumpAndSettle();
      expect(video1.captureCalls, 0);
      expect(existingBackend.savedThumbs, isEmpty);
      expect(
        existingBackend.returnedThumbProbes.single.every((b) => b == 0),
        isTrue,
      );
      await tester.pumpWidget(const MaterialApp(home: SizedBox.shrink()));
      await tester.pumpAndSettle();

      // 2. Read-only vault: skips auto-capture.
      final roBackend = _RecordingThumbBackend(initialEntries: videos)
        ..readOnly = true;
      final handle2 = _StubHandle();
      final video2 = _FakeVideoController(handle2);
      final session2 = MediaSession(
        handle: handle2,
        videoController: video2,
        backgroundThumbnailer: _NoopThumbnailer(),
        primaryVideoThumbGenerator: (_) async => false,
      );
      final app2 = PyxisAppController(roBackend, mediaSession: session2);
      await app2.pickExistingVault();
      await app2.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app2.dispose();
        await roBackend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: VideoPlayerScreen(app: app2, entry: videos[0]),
        ),
      );
      await tester.pumpAndSettle();
      video2.emitProgress(
        position: const Duration(seconds: 3),
        width: 1280,
        height: 720,
      );
      await tester.pumpAndSettle();
      expect(video2.captureCalls, 0);
      expect(roBackend.savedThumbs, isEmpty);
      await tester.pumpWidget(const MaterialApp(home: SizedBox.shrink()));
      await tester.pumpAndSettle();

      // 3. Remote vault: skips auto-capture.
      final remoteBackend = _RecordingThumbBackend(initialEntries: videos)
        ..remote = FfiRemoteDetails(
          name: 'RemoteVault',
          cachedBytes: BigInt.zero,
          needsPermission: false,
        )
        ..remoteReadOnly = false;
      final handleRemote = _StubHandle();
      final videoRemote = _FakeVideoController(handleRemote);
      final sessionRemote = MediaSession(
        handle: handleRemote,
        videoController: videoRemote,
        backgroundThumbnailer: _NoopThumbnailer(),
        primaryVideoThumbGenerator: (_) async => false,
      );
      final appRemote = PyxisAppController(
        remoteBackend,
        mediaSession: sessionRemote,
      );
      await appRemote.pickRemoteVault();
      await appRemote.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        appRemote.dispose();
        await remoteBackend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: VideoPlayerScreen(app: appRemote, entry: videos[0]),
        ),
      );
      await tester.pumpAndSettle();
      videoRemote.emitProgress(
        position: const Duration(seconds: 3),
        width: 1280,
        height: 720,
      );
      await tester.pumpAndSettle();
      expect(videoRemote.captureCalls, 0);
      expect(remoteBackend.savedThumbs, isEmpty);
      await tester.pumpWidget(const MaterialApp(home: SizedBox.shrink()));
      await tester.pumpAndSettle();

      // 4. Disc video: skips auto-capture, still pauses/resumes videoThumbs.
      final discBackend = _RecordingThumbBackend(initialEntries: videos);
      final handle3 = _StubHandle();
      final video3 = _FakeVideoController(handle3);
      final session3 = MediaSession(
        handle: handle3,
        videoController: video3,
        backgroundThumbnailer: _NoopThumbnailer(),
        primaryVideoThumbGenerator: (_) async => false,
      );
      final app3 = PyxisAppController(discBackend, mediaSession: session3);
      await app3.pickExistingVault();
      await app3.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app3.dispose();
        await discBackend.shutdown();
      });

      final discSource = DiscVideoSource(
        entryId: 'd' * 32,
        token: 'e' * 32,
        videos: [
          FfiEntryInfo(
            id: 't0',
            name: 'Title 1',
            size: BigInt.from(4096),
            kind: 'video',
            tags: const [],
          ),
        ],
      );
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: VideoPlayerScreen.disc(
            app: app3,
            source: discSource,
            initialIndex: 0,
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(session3.videoThumbs.isPaused, isTrue);
      video3.emitProgress(
        position: const Duration(seconds: 3),
        width: 720,
        height: 480,
      );
      await tester.pumpAndSettle();
      expect(video3.captureCalls, 0);
      expect(discBackend.savedThumbs, isEmpty);

      await tester.pumpWidget(const MaterialApp(home: SizedBox.shrink()));
      await tester.pumpAndSettle();
      expect(session3.videoThumbs.isPaused, isFalse);
    });
  });
}
