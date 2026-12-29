import 'dart:math';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/idle_controller.dart';
import 'package:pyxis/features/player/audio_mini_player.dart';
import 'package:pyxis/features/player/video_player_panels.dart';
import 'package:pyxis/features/player/video_player_screen.dart';
import 'package:pyxis/features/player/video_seek_bar.dart';
import 'package:pyxis/features/viewer/markdown_preview.dart';
import 'package:pyxis/features/viewer/pdf_viewer.dart';
import 'package:pyxis/features/viewer/photo_viewer.dart';
import 'package:pyxis/features/viewer/text_editor_screen.dart';
import 'package:pyxis/media/audio_controller.dart';
import 'package:pyxis/media/video_playlist.dart';

import 'fake_backend.dart';

FfiEntryInfo _entry(
  String idSeed,
  String name, {
  String kind = 'text',
  int size = 2048,
}) => FfiEntryInfo(
  id: idSeed.padRight(32, '0'),
  name: name,
  size: BigInt.from(size),
  kind: kind,
  tags: const [],
);

Future<PyxisAppController> _unlockBackend(FakePyxisBackend backend) async {
  final app = PyxisAppController(backend);
  await app.pickExistingVault();
  await app.unlockWithPassword('correct-horse-battery');
  return app;
}

class _FakeClockAppController extends PyxisAppController {
  _FakeClockAppController(super.backend, this.nowMs);

  int nowMs;
  AutoLockController? _fakeAutoLock;

  @override
  AutoLockController get autoLock => _fakeAutoLock ??= AutoLockController(
    onAutoLock: () => lockVault(reason: 'Auto-locked after inactivity.'),
    nowMs: () => nowMs,
  );
}

void main() {
  group('TextEditorScreen & PyxisMarkdownPreview QA fixes (#13, #2)', () {
    for (final viewport in const [Size(412, 915), Size(360, 740)]) {
      testWidgets(
        'narrow viewport ${viewport.width.toInt()}x${viewport.height.toInt()} has zero RenderFlex overflow',
        (tester) async {
          tester.view.physicalSize = viewport;
          tester.view.devicePixelRatio = 1.0;
          addTearDown(() {
            tester.view.resetPhysicalSize();
            tester.view.resetDevicePixelRatio();
          });

          final entry = _entry(
            't1',
            'Folder/very_long_quarterly_security_audit_notes_2025.md',
            size: 220,
          );
          final backend = FakePyxisBackend(initialEntries: [entry])
            ..fakeTextFiles[entry.id] =
                '# Title\n\nAlpha beta gamma delta epsilon zeta.';
          final app = await _unlockBackend(backend);
          addTearDown(() async {
            app.dispose();
            await backend.shutdown();
          });

          final errors = <FlutterErrorDetails>[];
          final oldOnError = FlutterError.onError;
          FlutterError.onError = errors.add;
          addTearDown(() => FlutterError.onError = oldOnError);

          await tester.pumpWidget(
            MaterialApp(
              theme: buildPyxisTheme(),
              home: TextEditorScreen(app: app, entry: entry),
            ),
          );
          await tester.pumpAndSettle();

          // Make dirty so dirty dot and "Unsaved changes" appear.
          await tester.enterText(
            find.byType(TextField).first,
            '# Title\n\nEdited text with alpha and alpha.',
          );
          await tester.pump(const Duration(milliseconds: 150));

          // Open overflow menu and trigger Find & Replace on narrow layout.
          await tester.tap(find.byTooltip('Editor options'));
          await tester.pumpAndSettle();
          expect(find.text('Find & Replace'), findsOneWidget);
          expect(find.text('Copy (auto-clears in 30s)'), findsOneWidget);

          await tester.tap(find.text('Find & Replace'));
          await tester.pumpAndSettle();

          // Toggle Edit/Preview icon button on narrow layout.
          await tester.tap(find.byTooltip('Preview'));
          await tester.pumpAndSettle();
          expect(find.byTooltip('Edit'), findsOneWidget);

          expect(
            errors,
            isEmpty,
            reason:
                'Expected zero layout/overflow errors at $viewport, got: $errors',
          );
        },
      );
    }

    testWidgets(
      'Esc closes editor when clean and prompts unsaved-changes dialog when dirty',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final entry = _entry('t2', 'notes.txt');
        final backend = FakePyxisBackend(initialEntries: [entry])
          ..fakeTextFiles[entry.id] = 'initial content';
        final app = await _unlockBackend(backend);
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
                  child: FilledButton(
                    onPressed: () => Navigator.of(ctx).push<void>(
                      MaterialPageRoute<void>(
                        builder: (_) =>
                            TextEditorScreen(app: app, entry: entry),
                      ),
                    ),
                    child: const Text('OPEN_EDITOR'),
                  ),
                ),
              ),
            ),
          ),
        );

        // Clean editor -> Esc pops immediately.
        await tester.tap(find.text('OPEN_EDITOR'));
        await tester.pumpAndSettle();
        await tester.tap(find.byType(TextField).first);
        await tester.pump();
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();
        expect(find.text('OPEN_EDITOR'), findsOneWidget);

        // Dirty editor -> Esc prompts unsaved-changes dialog.
        await tester.tap(find.text('OPEN_EDITOR'));
        await tester.pumpAndSettle();
        await tester.enterText(find.byType(TextField).first, 'modified text');
        await tester.pump(const Duration(milliseconds: 150));

        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();
        expect(find.byType(AlertDialog), findsOneWidget);
        expect(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text('Unsaved changes'),
          ),
          findsOneWidget,
        );

        await tester.tap(find.widgetWithText(OutlinedButton, 'Discard'));
        await tester.pumpAndSettle();
        expect(find.text('OPEN_EDITOR'), findsOneWidget);
      },
    );

    testWidgets(
      'shows auto-lock unsaved warning strip with Save now button during warning phase',
      (tester) async {
        tester.view.physicalSize = const Size(1000, 760);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final entry = _entry('t3', 'draft.md');
        final backend = FakePyxisBackend(initialEntries: [entry])
          ..fakeTextFiles[entry.id] = 'original';
        final app = _FakeClockAppController(backend, 100000);
        await app.pickExistingVault();
        await app.unlockWithPassword('correct-horse-battery');
        app.autoLock.configure(
          autoLockMinutes: 1,
          playbackKeepsUnlocked: true,
        );
        app.autoLock.setUnlocked(true);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: TextEditorScreen(app: app, entry: entry),
          ),
        );
        await tester.pumpAndSettle();

        // Enter edits so document is dirty.
        await tester.enterText(find.byType(TextField).first, 'unsaved draft');
        await tester.pump(const Duration(milliseconds: 150));

        expect(
          find.text('Not saved yet. When the vault locks, your changes are kept in a new note'),
          findsNothing,
        );

        // Advance fake clock 40s into the 1-minute auto-lock -> 20s left (warning phase).
        app.nowMs += 40000;
        app.autoLock.tick();
        await tester.pump();

        expect(
          find.text('Not saved yet. When the vault locks, your changes are kept in a new note'),
          findsOneWidget,
        );
        expect(find.text('Save now'), findsOneWidget);

        // Tapping "Save now" persists edits and hides the unsaved warning strip.
        await tester.tap(find.text('Save now'));
        await tester.pumpAndSettle();
        expect(backend.fakeTextFiles[entry.id], 'unsaved draft');
        expect(
          find.text('Not saved yet. When the vault locks, your changes are kept in a new note'),
          findsNothing,
        );

        // Let the 2s saved toast timer settle cleanly.
        await tester.pump(const Duration(seconds: 3));
      },
    );

    testWidgets(
      'split-view with word wrap disabled renders with zero RenderFlex overflow',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final entry = _entry('t5', 'wide.md');
        final backend = FakePyxisBackend(initialEntries: [entry])
          ..fakeTextFiles[entry.id] =
              '# Wide Note\n\n${'long_unwrapped_token_' * 20}';
        final app = await _unlockBackend(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        final errors = <FlutterErrorDetails>[];
        final oldOnError = FlutterError.onError;
        FlutterError.onError = errors.add;
        addTearDown(() => FlutterError.onError = oldOnError);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: TextEditorScreen(app: app, entry: entry),
          ),
        );
        await tester.pumpAndSettle();

        // Switch to Split view and disable word wrap.
        await tester.tap(find.text('Split'));
        await tester.pumpAndSettle();
        await tester.tap(find.byTooltip('Editor options'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Disable word wrap'));
        await tester.pumpAndSettle();

        expect(errors, isEmpty);
      },
    );

    testWidgets(
      'Find & Replace highlights matches in editor span and keeps focus on Enter',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final entry = _entry('t4', 'search.txt');
        final backend = FakePyxisBackend(initialEntries: [entry])
          ..fakeTextFiles[entry.id] = 'alpha one\nalpha two\nalpha three';
        final app = await _unlockBackend(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: TextEditorScreen(app: app, entry: entry),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byTooltip('Find & Replace (Ctrl+F)'));
        await tester.pumpAndSettle();

        final findField = find.widgetWithText(TextField, 'Find in document…');
        await tester.enterText(findField, 'alpha');
        await tester.pump();
        expect(find.text('1 / 3'), findsOneWidget);

        // Press Enter repeatedly in Find -> cycles matches while keeping focus.
        await tester.testTextInput.receiveAction(TextInputAction.done);
        await tester.pump();
        expect(find.text('2 / 3'), findsOneWidget);

        await tester.testTextInput.receiveAction(TextInputAction.done);
        await tester.pump();
        expect(find.text('3 / 3'), findsOneWidget);

        final findFocusNode = tester.widget<TextField>(findField).focusNode!;
        expect(findFocusNode.hasFocus, isTrue);

        // Verify the editor TextEditingController paints highlight background
        // spans even while _findFocus owns focus.
        final editorField = tester.widget<TextField>(
          find.byType(TextField).last,
        );
        final span = editorField.controller!.buildTextSpan(
          context: tester.element(find.byType(TextField).last),
          withComposing: false,
        );
        final highlightedSpans = (span.children ?? const <InlineSpan>[])
            .whereType<TextSpan>()
            .where((s) => s.style?.backgroundColor != null)
            .toList();
        expect(highlightedSpans.length, 3);
      },
    );

    testWidgets(
      'Markdown preview preserves intraword underscores, renders image alt chips, and renders GFM tables',
      (tester) async {
        const md = '''
Use `code` and my_variable_name plus photo_2025_01.jpg and _real italic_.

Here is ![Mountain sunrise](https://example.com/pic.jpg) inline.

| File | Size |
| :--- | ---: |
| alpha.txt | 12 KB |
| beta.md | 4 KB |
''';

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: const Scaffold(
              body: PyxisMarkdownPreview(markdown: md),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Image syntax rendered cleanly without stray '!'
        expect(find.text('[Image: Mountain sunrise]'), findsOneWidget);
        expect(find.textContaining('!['), findsNothing);

        // GFM table rendered as a Table widget with headers & body rows.
        expect(find.byType(Table), findsOneWidget);
        expect(find.text('File', findRichText: true), findsOneWidget);
        expect(find.text('alpha.txt', findRichText: true), findsOneWidget);
        expect(find.text('4 KB', findRichText: true), findsOneWidget);

        // Verify intraword underscores are NOT italicized while _real italic_ IS.
        final richTexts = tester
            .widgetList<RichText>(find.byType(RichText))
            .map((rt) => rt.text)
            .whereType<TextSpan>()
            .toList();

        bool hasItalicText(TextSpan root, String target) {
          if (root.text == target &&
              root.style?.fontStyle == FontStyle.italic) {
            return true;
          }
          for (final child in root.children ?? const <InlineSpan>[]) {
            if (child is TextSpan && hasItalicText(child, target)) return true;
          }
          return false;
        }

        expect(
          richTexts.any((rt) => hasItalicText(rt, 'real italic')),
          isTrue,
        );
        expect(
          richTexts.any((rt) => hasItalicText(rt, 'variable')),
          isFalse,
        );
        expect(
          richTexts.any((rt) => hasItalicText(rt, '2025')),
          isFalse,
        );
      },
    );
  });

  group('PdfViewerScreen QA fixes (#15)', () {
    testWidgets(
      'arrow keys in search field do not flip pages, zoom buttons lock PageView, and Go to page validates input',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final pdf = _entry('p1', 'manual.pdf', kind: 'pdf', size: 10240);
        final backend = FakePyxisBackend(initialEntries: [pdf])
          ..fakePdfPageCount = 120
          ..fakePdfSearchHits = const [];
        final app = await _unlockBackend(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: PdfViewerScreen(app: app, entry: pdf),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('1 / 120'), findsOneWidget);

        // Large PDF (> 100 pages) slider omits divisions.
        final slider = tester.widget<Slider>(find.byType(Slider));
        expect(slider.divisions, isNull);

        // Open search via toolbar, type query without submitting -> no false
        // "No matching text found." message before Find is run.
        await tester.tap(find.byTooltip('Search inside PDF'));
        await tester.pumpAndSettle();
        final searchField = find.widgetWithText(
          TextField,
          'Search text inside this PDF…',
        );
        await tester.enterText(searchField, 'missing-term');
        await tester.pump();
        expect(find.text('No matching text found.'), findsNothing);

        // ArrowRight / End while search TextField has focus MUST NOT flip pages.
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowRight);
        await tester.sendKeyEvent(LogicalKeyboardKey.end);
        await tester.pump();
        expect(find.text('1 / 120'), findsOneWidget);

        // Run search -> shows "No matching text found.", then close & reopen ->
        // cleared so it does not falsely show the stale no-match banner.
        await tester.tap(find.widgetWithText(FilledButton, 'Find'));
        await tester.pumpAndSettle();
        expect(find.text('No matching text found.'), findsOneWidget);

        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();
        expect(searchField, findsNothing);

        await tester.tap(find.byTooltip('Search inside PDF'));
        await tester.pumpAndSettle();
        expect(find.text('No matching text found.'), findsNothing);

        // Close search -> now ArrowRight flips to page 2.
        await tester.tap(find.byTooltip('Close search'));
        await tester.pumpAndSettle();
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowRight);
        await tester.pumpAndSettle();
        expect(find.text('2 / 120'), findsOneWidget);

        // Desktop Zoom In button zooms to 125% and immediately locks PageView.
        expect(find.text('100%'), findsOneWidget);
        await tester.tap(find.byTooltip('Zoom in (+)'));
        await tester.pumpAndSettle();
        expect(find.text('125%'), findsOneWidget);
        final lockedPageView = tester.widget<PageView>(find.byType(PageView));
        expect(lockedPageView.physics, isA<NeverScrollableScrollPhysics>());

        // Reset zoom unlocks PageView.
        await tester.tap(find.text('125%'));
        await tester.pumpAndSettle();
        expect(find.text('100%'), findsOneWidget);
        final unlockedPageView = tester.widget<PageView>(find.byType(PageView));
        expect(unlockedPageView.physics, isNull);

        // Go to page pre-selects current page and shows validation error on bad input.
        await tester.tap(find.text('2 / 120'));
        await tester.pumpAndSettle();
        final pageInput = tester.widget<TextField>(find.byType(TextField).last);
        expect(pageInput.controller!.text, '2');
        expect(
          pageInput.controller!.selection,
          const TextSelection(baseOffset: 0, extentOffset: 1),
        );

        await tester.enterText(find.byType(TextField).last, '999');
        await tester.tap(find.widgetWithText(FilledButton, 'Go'));
        await tester.pump();
        expect(
          find.text('Enter a page number between 1 and 120.'),
          findsOneWidget,
        );

        await tester.enterText(find.byType(TextField).last, '42');
        await tester.tap(find.widgetWithText(FilledButton, 'Go'));
        await tester.pumpAndSettle();
        expect(find.text('42 / 120'), findsOneWidget);
      },
    );
  });

  group('PhotoViewerScreen QA fixes (#20)', () {
    testWidgets(
      'supports LogicalKeyboardKey.add zoom, uses pause icon for slideshow, and updates HUD size after EXIF strip',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final img1 = _entry('i1', 'beach.jpg', kind: 'image', size: 4096);
        final img2 = _entry('i2', 'forest.jpg', kind: 'image', size: 2048);
        final backend = FakePyxisBackend(initialEntries: [img1, img2])
          ..fakeExifEntries.add(img1.id);
        final app = await _unlockBackend(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: PhotoViewerScreen(
              app: app,
              images: [img1, img2],
              initialIndex: 0,
            ),
          ),
        );
        await tester.pumpAndSettle();

        // LogicalKeyboardKey.add (Shift+= producing '+') zooms past 100%.
        expect(find.textContaining('100%'), findsOneWidget);
        await tester.sendKeyDownEvent(
          LogicalKeyboardKey.add,
          physicalKey: PhysicalKeyboardKey.equal,
        );
        await tester.sendKeyUpEvent(
          LogicalKeyboardKey.add,
          physicalKey: PhysicalKeyboardKey.equal,
        );
        await tester.pumpAndSettle();
        expect(find.textContaining('125%'), findsOneWidget);

        // Start slideshow -> pause button uses bundled 'pause' icon, not 'x'.
        await tester.tap(find.text('Slideshow'));
        await tester.pump();
        expect(find.text('Pause slideshow'), findsOneWidget);
        final pauseIcons = tester
            .widgetList<PyxisIcon>(find.byType(PyxisIcon))
            .where((icon) => icon.name == 'pause');
        expect(pauseIcons, isNotEmpty);

        // Stop slideshow before finishing.
        await tester.tap(find.text('Pause slideshow'));
        await tester.pump();

        // Open desktop info panel, strip EXIF, verify top HUD size updates from
        // 4096 bytes to 3072 bytes.
        expect(find.textContaining(formatSize(4096)), findsOneWidget);
        await tester.sendKeyEvent(LogicalKeyboardKey.keyI);
        await tester.pumpAndSettle();
        await tester.tap(find.text('Strip EXIF metadata'));
        await tester.pumpAndSettle();
        expect(find.textContaining(formatSize(3072)), findsWidgets);
      },
    );

    testWidgets(
      'narrow touch layout opens mobile details sheet when I is pressed',
      (tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final img1 = _entry('i3', 'portrait.jpg', kind: 'image', size: 2048);
        final backend = FakePyxisBackend(initialEntries: [img1]);
        final app = await _unlockBackend(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: PhotoViewerScreen(
              app: app,
              images: [img1],
              initialIndex: 0,
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.sendKeyEvent(LogicalKeyboardKey.keyI);
        await tester.pumpAndSettle();
        expect(find.text('Path: portrait.jpg'), findsOneWidget);
      },
    );
  });

  group('Audio & Video players QA fixes (#21)', () {
    test(
      '1-track shuffle hasNext is false, Fisher-Yates shuffle visits all tracks without bounce, and previous walks history',
      () async {
        final t1 = _entry('a1', 'one.mp3', kind: 'audio');
        final t2 = _entry('a2', 'two.mp3', kind: 'audio');
        final t3 = _entry('a3', 'three.mp3', kind: 'audio');
        final t4 = _entry('a4', 'four.mp3', kind: 'audio');

        final audio = PyxisAudioController(handle: null, random: Random(7));
        addTearDown(audio.dispose);

        // 1-track queue + shuffle ON + repeat OFF -> hasNext is false.
        await audio.playQueue([t1]);
        audio.toggleShuffle();
        expect(audio.shuffle, isTrue);
        expect(audio.hasNext, isFalse);

        // Multi-track queue with shuffle ON -> Fisher-Yates visits all 4 tracks
        // once with no A->B->A bounce and previous() walks back.
        await audio.playQueue([t1, t2, t3, t4], startIndex: 0);
        final expectedOrder = List<int>.from(audio.shuffleOrder);
        expect(expectedOrder.length, 4);
        expect(expectedOrder.first, 0);
        expect(expectedOrder.toSet(), {0, 1, 2, 3});

        final visited = <int>[audio.currentIndex];
        while (audio.hasNext) {
          await audio.next();
          visited.add(audio.currentIndex);
        }
        expect(visited, expectedOrder);
        expect(audio.hasNext, isFalse);

        // Walk backward through shuffled history.
        await audio.previous();
        expect(audio.currentIndex, expectedOrder[2]);
        await audio.previous();
        expect(audio.currentIndex, expectedOrder[1]);
        await audio.previous();
        expect(audio.currentIndex, expectedOrder[0]);
      },
    );

    test(
      'audio 3-second threshold flips hasPrevious on track #1 and notifies listeners',
      () async {
        final t1 = _entry('b1', 'solo.flac', kind: 'audio');
        final audio = PyxisAudioController(handle: null);
        addTearDown(audio.dispose);

        await audio.playQueue([t1]);
        expect(audio.hasPrevious, isFalse);

        var notifications = 0;
        audio.addListener(() => notifications++);

        await audio.seek(const Duration(seconds: 4));
        expect(audio.hasPrevious, isTrue);
        expect(notifications, greaterThanOrEqualTo(1));

        await audio.previous();
        expect(audio.position, Duration.zero);
        expect(audio.hasPrevious, isFalse);
      },
    );

    test(
      'removeDeletedEntries prunes non-active tracks and stops playback when active track is deleted',
      () async {
        final t1 = _entry('c1', 'a.mp3', kind: 'audio');
        final t2 = _entry('c2', 'b.mp3', kind: 'audio');
        final t3 = _entry('c3', 'c.mp3', kind: 'audio');
        final audio = PyxisAudioController(handle: null, random: Random(3));
        addTearDown(audio.dispose);

        await audio.playQueue([t1, t2, t3], startIndex: 1);
        audio.toggleShuffle();
        expect(audio.currentTrack?.id, t2.id);

        // Delete non-active track t1 -> playback continues on t2 at remapped index 0.
        await audio.removeDeletedEntries({t1.id});
        expect(audio.queue.map((e) => e.id).toList(), [t2.id, t3.id]);
        expect(audio.currentTrack?.id, t2.id);
        expect(audio.isPlaying, isTrue);
        expect(audio.shuffleOrder.toSet(), {0, 1});

        // Delete active track t2 -> stops playback cleanly and prunes queue.
        await audio.removeDeletedEntries({t2.id});
        expect(audio.isPlaying, isFalse);
        expect(audio.currentTrack, isNull);
        expect(audio.queue.map((e) => e.id).toList(), [t3.id]);
      },
    );

    testWidgets(
      'AudioMiniPlayerBar & Now Playing sheet expose mute/volume controls cleanly',
      (tester) async {
        tester.view.physicalSize = const Size(1000, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final t1 = _entry('d1', 'song.mp3', kind: 'audio', size: 5120);
        final audio = PyxisAudioController(handle: null);
        addTearDown(audio.dispose);
        await audio.playQueue([t1]);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: Scaffold(
              bottomNavigationBar: AudioMiniPlayerBar(audio: audio),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Desktop mini-bar mute button toggles audio volume to 0 and back.
        await tester.tap(find.byTooltip('Mute'));
        await tester.pump();
        expect(audio.volume, 0.0);
        await tester.tap(find.byTooltip('Unmute'));
        await tester.pump();
        expect(audio.volume, 100.0);

        // Open Now Playing sheet and verify volume slider + percentage.
        await tester.tap(find.text('song.mp3'));
        await tester.pumpAndSettle();
        expect(find.text('100%'), findsOneWidget);
      },
    );

    testWidgets(
      'VideoPlayerScreen hides thumbnail capture on read-only vaults and VideoSettingsPanel highlights Auto tracks',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final vid = _entry('v1', 'clip.mp4', kind: 'video', size: 4096);
        final backend = FakePyxisBackend(initialEntries: [vid])
          ..readOnly = true;
        final app = await _unlockBackend(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: VideoPlayerScreen(app: app, entry: vid),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byTooltip('Save current frame as thumbnail'),
          findsNothing,
        );

        // Verify VideoSettingsPanel highlights 'Auto' when trackId == 'auto'.
        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: Scaffold(
              body: VideoSettingsPanel(
                onClose: () {},
                rate: 1.0,
                onRate: (_) {},
                fit: VideoFit.fit,
                onFit: (_) {},
                aspect: null,
                onAspect: (_) {},
                rotation: 0,
                onRotate: () {},
                zoom: 1.0,
                onZoomIn: () {},
                onZoomOut: () {},
                onZoomReset: () {},
                audioTracks: const [('1', 'English'), ('2', 'French')],
                audioTrackId: 'auto',
                onAudioTrack: (_) {},
                subtitleTracks: const [('1', 'English CC')],
                subtitleTrackId: 'auto',
                onSubtitleTrack: (_) {},
                loopA: null,
                loopB: null,
                onLoop: () {},
                autoplay: true,
                onAutoplay: (_) {},
                repeat: VideoRepeatMode.off,
                onRepeat: (_) {},
                shuffle: false,
                onShuffle: (_) {},
                hasPlaylist: false,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final selectedAutoChips = tester
            .widgetList<ChoiceChip>(find.widgetWithText(ChoiceChip, 'Auto'))
            .where((c) => c.selected)
            .length;
        // Aspect ratio Auto + Audio track Auto + Subtitles Auto = 3 selected Auto chips!
        expect(selectedAutoChips, 3);
      },
    );

    testWidgets(
      'VideoSeekBar cancels commit timer cleanly on dispose within 250ms of scrubbing',
      (tester) async {
        final pos = ValueNotifier<Duration>(const Duration(seconds: 10));
        final buf = ValueNotifier<Duration>(const Duration(seconds: 30));
        addTearDown(() {
          pos.dispose();
          buf.dispose();
        });
        Duration? committed;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: Scaffold(
              body: Center(
                child: SizedBox(
                  width: 300,
                  child: VideoSeekBar(
                    position: pos,
                    buffer: buf,
                    duration: const Duration(seconds: 100),
                    onSeek: (d) => committed = d,
                  ),
                ),
              ),
            ),
          ),
        );

        // Tap the middle of the seek bar -> schedules 250ms _commitTimer.
        await tester.tap(find.byType(VideoSeekBar));
        await tester.pump();
        expect(committed, isNotNull);

        // Dispose immediately before 250ms elapses -> must not leak pending timer.
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pump();
      },
    );
  });
}
