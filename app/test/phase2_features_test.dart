import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/backend.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/context_menu.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/features/container/container_screen.dart';
import 'package:pyxis/features/viewer/gallery_view.dart';
import 'package:pyxis/features/viewer/marquee.dart';
import 'package:pyxis/features/viewer/photo_viewer.dart';
import 'package:pyxis/features/viewer/text_editor_screen.dart';
import 'package:pyxis/media/audio_controller.dart';

import 'fake_backend.dart';

void main() {
  group('Phase 2 helpers', () {
    test('canStripExifMetadata matches JPEG, PNG, and WebP only', () {
      expect(canStripExifMetadata('Trips/IMG_01.JPG'), isTrue);
      expect(canStripExifMetadata('pic.jpeg'), isTrue);
      expect(canStripExifMetadata('shot.png'), isTrue);
      expect(canStripExifMetadata('photo.webp'), isTrue);
      expect(canStripExifMetadata('anim.gif'), isFalse);
      expect(canStripExifMetadata('notes.md'), isFalse);
      expect(canStripExifMetadata('clip.mp4'), isFalse);
    });

    test('audioFileBadge extracts crisp uppercase extension', () {
      expect(audioFileBadge('Albums/track.flac'), 'FLAC');
      expect(audioFileBadge('memo.opus'), 'OPUS');
      expect(audioFileBadge('song.mp3'), 'MP3');
      expect(audioFileBadge('noext'), 'AUDIO');
    });

    test('isInScrollbarGutter detects trailing scrollbar hit area', () {
      const vp = Size(1000, 600);
      expect(isInScrollbarGutter(const Offset(990, 120), vp), isTrue);
      expect(isInScrollbarGutter(const Offset(976, 120), vp), isTrue);
      expect(isInScrollbarGutter(const Offset(900, 120), vp), isFalse);
      expect(
        isInScrollbarGutter(const Offset(10, 120), vp, isRtl: true),
        isTrue,
      );
      expect(
        isInScrollbarGutter(const Offset(100, 120), vp, isRtl: true),
        isFalse,
      );
    });
  });

  group('Encrypted in-vault audio player', () {
    test('PyxisAudioController manages queue, repeat, speed, and stopOnLock', () async {
      final audio = PyxisAudioController(handle: null);
      addTearDown(audio.dispose);

      final tracks = [
        FfiEntryInfo(
          id: 'a1',
          name: 'Music/01_intro.flac',
          size: BigInt.from(4096),
          kind: 'audio',
          tags: const [],
        ),
        FfiEntryInfo(
          id: 'a2',
          name: 'Music/02_main.mp3',
          size: BigInt.from(8192),
          kind: 'audio',
          tags: const [],
        ),
      ];

      expect(audio.isActive, isFalse);
      await audio.playQueue(tracks, startIndex: 0);
      expect(audio.isActive, isTrue);
      expect(audio.isPlaying, isTrue);
      expect(audio.currentTrack?.id, 'a1');

      await audio.next();
      expect(audio.currentTrack?.id, 'a2');

      // Repeat off at end stays on last track; Repeat all wraps to 0.
      audio.cycleRepeatMode();
      expect(audio.repeatMode, AudioRepeatMode.all);
      await audio.next();
      expect(audio.currentTrack?.id, 'a1');

      audio.cycleRepeatMode();
      expect(audio.repeatMode, AudioRepeatMode.one);

      await audio.cycleSpeed();
      expect(audio.speed, 1.25);

      await audio.togglePlayPause();
      expect(audio.isPlaying, isFalse);

      // Lock must immediately clear queue & playback state.
      await audio.stopOnLock();
      expect(audio.isActive, isFalse);
      expect(audio.isPlaying, isFalse);
      expect(audio.queue, isEmpty);
      expect(audio.currentTrack, isNull);
    });

    testWidgets('VaultShell shows docked AudioMiniPlayerBar and clears it on Lock', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final backend = FakePyxisBackend();
      final song = FfiEntryInfo(
        id: 'audio01',
        name: 'midnight_drive.mp3',
        size: BigInt.from(3500000),
        kind: 'audio',
        tags: const [],
      );
      backend.entries.add(song);

      final app = PyxisAppController(backend);
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ListenableBuilder(
            listenable: Listenable.merge([app, browser]),
            builder: (_, _) => VaultShell(
              app: app,
              browser: browser,
              galleryBuilder: (ctx, items) => VaultGalleryView(
                app: app,
                browser: browser,
                items: items,
                onOpenAudio: (e) => app.audio.playQueue([e]),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Mini-player hidden before playing audio.
      expect(find.byTooltip('Stop audio'), findsNothing);

      // Tap the audio tile -> starts playback and docks the mini-player bar.
      await tester.tap(find.text('midnight_drive.mp3'));
      await tester.pumpAndSettle();
      expect(find.byTooltip('Stop audio'), findsOneWidget);
      expect(find.byTooltip('Pause'), findsOneWidget);

      // Lock vault -> mini-player immediately disappears & audio state wiped.
      await app.lockVault();
      await tester.pumpAndSettle();
      expect(app.audio.isActive, isFalse);
      expect(find.byTooltip('Stop audio'), findsNothing);
    });
  });

  group('Desktop right-click context menus', () {
    testWidgets('Right-clicking an image tile shows Open, Strip EXIF, Rename, Delete', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final backend = FakePyxisBackend();
      final photo = FfiEntryInfo(
        id: 'img_exif_1',
        name: 'sunset.jpg',
        size: BigInt.from(20480),
        kind: 'image',
        tags: const [],
      );
      backend.entries.add(photo);
      backend.fakeExifEntries.add(photo.id);

      final app = PyxisAppController(backend);
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ListenableBuilder(
            listenable: Listenable.merge([app, browser]),
            builder: (_, _) => VaultShell(
              app: app,
              browser: browser,
              galleryBuilder: (ctx, items) => VaultGalleryView(
                app: app,
                browser: browser,
                items: items,
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Secondary (right) click on the photo tile.
      final tileCenter = tester.getCenter(find.text('sunset.jpg'));
      final gesture = await tester.startGesture(
        tileCenter,
        kind: PointerDeviceKind.mouse,
        buttons: kSecondaryMouseButton,
      );
      await gesture.up();
      await tester.pumpAndSettle();

      expect(find.text('Open'), findsOneWidget);
      expect(find.text('Strip EXIF metadata'), findsOneWidget);
      expect(find.text('Rename…'), findsOneWidget);
      // In the menu, and in the bar for the selection.
      expect(find.text('Delete'), findsNWidgets(2));

      // Tap "Strip EXIF metadata" from the right-click menu.
      await tester.tap(find.text('Strip EXIF metadata'));
      await tester.pumpAndSettle();

      expect(backend.strippedEntryIds, contains(photo.id));
      expect(browser.hasSelection, isFalse);

      // Right-click again, then dismiss the menu by tapping outside -> deselects cleanly.
      final gesture2 = await tester.startGesture(
        tileCenter,
        kind: PointerDeviceKind.mouse,
        buttons: kSecondaryMouseButton,
      );
      await gesture2.up();
      await tester.pumpAndSettle();
      expect(browser.hasSelection, isTrue);

      await tester.tapAt(const Offset(10, 10));
      await tester.pumpAndSettle();
      expect(browser.hasSelection, isFalse);
    });

    testWidgets('Right-clicking empty vault canvas shows New text note & Refresh', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ListenableBuilder(
            listenable: Listenable.merge([app, browser]),
            builder: (_, _) => VaultShell(app: app, browser: browser),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final center = tester.getCenter(find.text('This folder is empty.'));
      final gesture = await tester.startGesture(
        center,
        kind: PointerDeviceKind.mouse,
        buttons: kSecondaryMouseButton,
      );
      await gesture.up();
      await tester.pumpAndSettle();

      expect(find.text('New text note…'), findsOneWidget);
      expect(find.text('New folder…'), findsOneWidget);
      expect(find.text('Refresh'), findsOneWidget);
    });

    testWidgets('Dragging desktop scrollbar gutter does not trigger marquee selection', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1000, 500);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final backend = FakePyxisBackend();
      for (var i = 0; i < 40; i++) {
        backend.entries.add(
          FfiEntryInfo(
            id: 'item_${i.toString().padLeft(3, '0')}',
            name: 'note_$i.md',
            size: BigInt.from(128),
            kind: 'text',
            tags: const [],
          ),
        );
      }

      final app = PyxisAppController(backend);
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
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
              listenable: Listenable.merge([app, browser]),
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

      // Drag vertically along the right scrollbar gutter (x = 994).
      final gesture = await tester.startGesture(
        const Offset(994, 40),
        kind: PointerDeviceKind.mouse,
        buttons: kPrimaryMouseButton,
      );
      await gesture.moveTo(const Offset(994, 320));
      await tester.pump();
      await gesture.up();
      await tester.pumpAndSettle();

      expect(browser.hasSelection, isFalse);
      expect(find.byType(MarqueeOverlay), findsNothing);
    });
  });

  group('Full-text note search, EXIF scrubber, and Duplicate Finder UI', () {
    testWidgets('Command Palette searches note contents and passes line/query to editor', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final backend = FakePyxisBackend();
      final note = FfiEntryInfo(
        id: 'note_search_1',
        name: 'vault_plan.md',
        size: BigInt.from(80),
        kind: 'text',
        tags: const [],
      );
      backend.entries.add(note);
      backend.fakeTextFiles[note.id] =
          'Line 1\nTop secret passphrase zebra-omega\nLine 3';

      final app = PyxisAppController(backend);
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      FfiEntryInfo? openedEntry;
      int? openedLine;
      String? openedQuery;

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ListenableBuilder(
            listenable: Listenable.merge([app, browser]),
            builder: (_, _) => VaultShell(
              app: app,
              browser: browser,
              onOpenText: (
                e, {
                initialContent,
                initialLine,
                initialSearchQuery,
              }) {
                openedEntry = e;
                openedLine = initialLine;
                openedQuery = initialSearchQuery;
              },
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.textContaining('Jump'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.widgetWithText(
          TextField,
          'Search files, note text, folders, #tags, or commands…',
        ),
        'zebra-omega',
      );
      await tester.pump(const Duration(milliseconds: 220));
      await tester.pumpAndSettle();

      expect(find.textContaining('Line 2:'), findsOneWidget);
      await tester.tap(find.textContaining('Line 2:'));
      await tester.pumpAndSettle();

      expect(openedEntry?.id, note.id);
      expect(openedLine, 2);
      expect(openedQuery, 'zebra-omega');
    });

    testWidgets('TextEditorScreen jumps to initialLine & opens Find for initialSearchQuery', (
      tester,
    ) async {
      final backend = FakePyxisBackend();
      final note = FfiEntryInfo(
        id: 'note_jump_1',
        name: 'journal.md',
        size: BigInt.from(50),
        kind: 'text',
        tags: const [],
      );
      backend.entries.add(note);
      backend.fakeTextFiles[note.id] = 'Alpha\nBeta needle gamma\nDelta';

      final app = PyxisAppController(backend);
      await app.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: TextEditorScreen(
            app: app,
            entry: note,
            initialLine: 2,
            initialSearchQuery: 'needle',
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('1 / 1'), findsOneWidget);
    });

    testWidgets('PhotoViewerScreen Details card exposes Strip EXIF metadata button', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final backend = FakePyxisBackend();
      final photo = FfiEntryInfo(
        id: 'photo_exif_ui',
        name: 'camera.jpg',
        size: BigInt.from(50000),
        kind: 'image',
        tags: const [],
      );
      backend.entries.add(photo);
      backend.fakeExifEntries.add(photo.id);

      final app = PyxisAppController(backend);
      await app.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: PhotoViewerScreen(
            app: app,
            images: [photo],
            initialIndex: 0,
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byTooltip('Details (I)'));
      await tester.pumpAndSettle();

      expect(find.text('Strip EXIF metadata'), findsOneWidget);
      await tester.tap(find.text('Strip EXIF metadata'));
      await tester.pumpAndSettle();

      expect(backend.strippedEntryIds, contains(photo.id));
    });

    testWidgets('ContainerScreen scans and safely deletes duplicate files', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 1600);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final backend = FakePyxisBackend();
      final e1 = FfiEntryInfo(
        id: 'dup1',
        name: 'Photos/a.jpg',
        size: BigInt.from(4096),
        kind: 'image',
        tags: const [],
      );
      final e2 = FfiEntryInfo(
        id: 'dup2',
        name: 'Backup/a_copy.jpg',
        size: BigInt.from(4096),
        kind: 'image',
        tags: const [],
      );
      backend.entries.addAll([e1, e2]);
      backend.fakeDuplicatesResult = const DuplicateScanResult(
        groups: [
          DuplicateGroup(
            size: 4096,
            entries: [
              DuplicateEntry(
                id: 'dup1',
                name: 'Photos/a.jpg',
                size: 4096,
                kind: 'image',
                tags: [],
              ),
              DuplicateEntry(
                id: 'dup2',
                name: 'Backup/a_copy.jpg',
                size: 4096,
                kind: 'image',
                tags: [],
              ),
            ],
          ),
        ],
        duplicateFiles: 1,
        reclaimableBytes: 4096,
      );

      final app = PyxisAppController(backend);
      await app.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ContainerScreen(app: app),
        ),
      );
      await tester.pumpAndSettle();

      await tester.ensureVisible(find.text('Scan for duplicates'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Scan for duplicates'));
      await tester.pumpAndSettle();

      await tester.ensureVisible(find.text('Backup/a_copy.jpg'));
      await tester.pumpAndSettle();
      expect(find.text('Photos/a.jpg'), findsOneWidget);
      expect(find.text('Backup/a_copy.jpg'), findsOneWidget);
      expect(find.text('Keep'), findsOneWidget);

      await tester.ensureVisible(find.widgetWithText(TextButton, 'Delete'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(TextButton, 'Delete'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Delete copies'));
      await tester.pumpAndSettle();

      expect(backend.entries.map((e) => e.id), ['dup1']);
      expect(
        backend.duplicateScans,
        1,
        reason: 'the whole vault is not read again',
      );
      expect(find.text('Keep'), findsNothing);
    });

    test('a scan forgets files that are gone or have another size', () {
      DuplicateEntry entry(String id) =>
          DuplicateEntry(id: id, name: id, size: 5, kind: 'other', tags: const []);
      final scan = DuplicateScanResult(
        groups: [
          DuplicateGroup(size: 5, entries: [entry('a'), entry('b'), entry('c')]),
          DuplicateGroup(size: 5, entries: [entry('d'), entry('e')]),
        ],
        duplicateFiles: 3,
        reclaimableBytes: 15,
      );
      final left = scan.stillIn({'a': 5, 'b': 5, 'c': 6, 'd': 5});
      expect(left.groups.single.entries.map((e) => e.id), ['a', 'b']);
      expect(left.duplicateFiles, 1);
      expect(left.reclaimableBytes, 5);
    });

    testWidgets('the search for duplicates shows progress and can be cancelled', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 1600);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      await app.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ContainerScreen(app: app),
        ),
      );
      await tester.pumpAndSettle();

      final answer = Completer<void>();
      backend.duplicatesAnswer = answer.future;
      backend.operationRunning = true;
      await tester.ensureVisible(find.text('Scan for duplicates'));
      await tester.tap(find.text('Scan for duplicates'));
      await tester.pump();
      app.progress = const ProgressState(
        label: 'Comparing files…',
        done: 1,
        total: 4,
        cancellable: true,
      );
      app.notifyListeners();
      await tester.pump();
      expect(find.text('Comparing files…'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      expect(backend.cancelCalls, 1);

      backend.operationRunning = false;
      answer.completeError(
        const FfiError(
          code: 'cancelled',
          message: 'Cancelled.',
          hint: '',
          detail: '',
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Scan for duplicates'), findsOneWidget);
      expect(find.text('Cancelled.'), findsNothing);
      expect(app.progress, isNull);
    });
  });
}
