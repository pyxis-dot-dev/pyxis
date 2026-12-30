import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/features/viewer/text_editor_screen.dart';

import 'fake_backend.dart';

void main() {
  group('Text editor pure helpers', () {
    test('TextDocumentStats computes lines, words, bytes, and cursor position', () {
      final empty = TextDocumentStats.compute(
        '',
        const TextSelection.collapsed(offset: 0),
      );
      expect(empty.lines, 1);
      expect(empty.words, 0);
      expect(empty.bytes, 0);
      expect(empty.cursorLine, 1);
      expect(empty.cursorCol, 1);

      const doc = 'Hello world\nSecond line 🌍';
      final stats = TextDocumentStats.compute(
        doc,
        const TextSelection.collapsed(offset: 15),
      );
      expect(stats.lines, 2);
      expect(stats.words, 5);
      expect(stats.cursorLine, 2);
      expect(stats.cursorCol, 4);
      expect(stats.bytes, greaterThan(doc.length));
    });

    test('findTextMatches supports case-insensitive and case-sensitive search', () {
      const sample = 'Pyxis vault pyxis PYXIS';
      final ci = findTextMatches(sample, 'pyxis', caseSensitive: false);
      expect(ci.length, 3);
      expect(ci[0], const TextRange(start: 0, end: 5));
      expect(ci[1], const TextRange(start: 12, end: 17));
      expect(ci[2], const TextRange(start: 18, end: 23));

      final cs = findTextMatches(sample, 'pyxis', caseSensitive: true);
      expect(cs.length, 1);
      expect(cs.first, const TextRange(start: 12, end: 17));
    });

    test('isMarkdownFileName and textFileBadge classify extensions accurately', () {
      expect(isMarkdownFileName('Notes/plan.md'), isTrue);
      expect(isMarkdownFileName('README.MARKDOWN'), isTrue);
      expect(isMarkdownFileName('log.txt'), isFalse);

      expect(textFileBadge('Notes/plan.md'), 'MD');
      expect(textFileBadge('doc.markdown'), 'MD');
      expect(textFileBadge('config.json'), 'JSON');
      expect(textFileBadge('plain'), 'TXT');
    });

    test('draftPathFor names a new file next to the note', () {
      expect(draftPathFor('Notes/plan.md', {}), 'Notes/plan (unsaved changes).md');
      expect(draftPathFor('plan', {}), 'plan (unsaved changes)');
      expect(draftPathFor('a.b/.notes', {}), 'a.b/.notes (unsaved changes)');
      expect(
        draftPathFor('x.txt', {
          'x (unsaved changes).txt',
          'x (unsaved changes 2).txt',
        }),
        'x (unsaved changes 3).txt',
      );
    });
  });

  group('TextEditorScreen widget tests', () {
    Future<(FakePyxisBackend, PyxisAppController, FfiEntryInfo)> setupVault({
      String fileName = 'Notes/journal.md',
      String content = '# Secret Title\n\nAlpha beta alpha.',
    }) async {
      final entry = FfiEntryInfo(
        id: 'text0000000000000000000000000001',
        name: fileName,
        size: BigInt.from(content.length),
        kind: 'text',
        tags: const ['private'],
      );
      final backend = FakePyxisBackend(initialEntries: [entry]);
      backend.fakeTextFiles[entry.id] = content;
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      return (backend, app, entry);
    }

    testWidgets('loads encrypted text, saves edits, and switches to Markdown preview', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final (backend, app, entry) = await setupVault();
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

      expect(find.text('journal.md'), findsOneWidget);
      expect(find.text('MD'), findsOneWidget);
      expect(find.textContaining('Alpha beta alpha.'), findsOneWidget);

      // Edit text -> becomes dirty -> Save persists to backend.
      await tester.enterText(
        find.byType(TextField).first,
        '# Updated Heading\n\n- [x] Encrypted note',
      );
      await tester.pump();
      expect(find.text('Unsaved changes'), findsOneWidget);

      await tester.tap(find.widgetWithText(FilledButton, 'Save'));
      await tester.pumpAndSettle();

      expect(
        backend.fakeTextFiles[entry.id],
        '# Updated Heading\n\n- [x] Encrypted note',
      );
      expect(find.text('Saved to vault'), findsOneWidget);

      // Switch to Preview mode and verify Markdown renders offline.
      await tester.tap(find.text('Preview'));
      await tester.pumpAndSettle();
      expect(find.text('Updated Heading', findRichText: true), findsOneWidget);
      expect(find.text('Encrypted note', findRichText: true), findsOneWidget);

      // Let the 2-second "Saved to vault" status timer settle cleanly.
      await tester.pump(const Duration(seconds: 3));
    });

    testWidgets('find & replace updates text and unsaved-changes guard prompts on close', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final (backend, app, entry) = await setupVault(
        fileName: 'todo.txt',
        content: 'apple banana apple',
      );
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
                      builder: (_) => TextEditorScreen(app: app, entry: entry),
                    ),
                  ),
                  child: const Text('OPEN_EDITOR'),
                ),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('OPEN_EDITOR'));
      await tester.pumpAndSettle();

      // Open Find & Replace bar and Replace all.
      await tester.tap(find.byTooltip('Find & Replace (Ctrl+F)'));
      await tester.pumpAndSettle();
      await tester.enterText(find.widgetWithText(TextField, 'Find in document…'), 'apple');
      await tester.pump();
      expect(find.text('1 / 2'), findsOneWidget);

      await tester.tap(find.widgetWithText(TextButton, 'Replace'));
      await tester.pumpAndSettle();
      await tester.enterText(find.widgetWithText(TextField, 'Replace with…'), 'pear');
      await tester.pump();
      await tester.tap(find.widgetWithText(OutlinedButton, 'Replace all'));
      await tester.pump();

      expect(find.textContaining('pear banana pear'), findsOneWidget);

      // Tapping close with unsaved changes opens the confirmation dialog.
      await tester.tap(find.byTooltip('Close editor'));
      await tester.pumpAndSettle();
      expect(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.text('Unsaved changes'),
        ),
        findsOneWidget,
      );

      // Discard closes the editor without writing to the backend.
      await tester.tap(find.widgetWithText(OutlinedButton, 'Discard'));
      await tester.pumpAndSettle();
      expect(find.text('OPEN_EDITOR'), findsOneWidget);
      expect(backend.fakeTextFiles[entry.id], 'apple banana apple');
    });

    testWidgets('locking the vault wipes plaintext and pops the editor route', (
      tester,
    ) async {
      final (backend, app, entry) = await setupVault();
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
                      builder: (_) => TextEditorScreen(app: app, entry: entry),
                    ),
                  ),
                  child: const Text('ROOT'),
                ),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('ROOT'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Alpha beta alpha.'), findsOneWidget);

      await app.lockVault();
      await tester.pumpAndSettle();
      expect(find.text('ROOT'), findsOneWidget);
      expect(find.textContaining('Alpha beta alpha.'), findsNothing);
    });

    /// The editor on top of a page, with changes that are not saved.
    Future<(FakePyxisBackend, PyxisAppController, FfiEntryInfo)> editing(
      WidgetTester tester,
    ) async {
      final (backend, app, entry) = await setupVault();
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: Builder(
            builder: (ctx) => Scaffold(
              body: FilledButton(
                onPressed: () => Navigator.of(ctx).push<void>(
                  MaterialPageRoute<void>(
                    builder: (_) => TextEditorScreen(app: app, entry: entry),
                  ),
                ),
                child: const Text('ROOT'),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('ROOT'));
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField).first, 'Not saved yet');
      await tester.pump();
      return (backend, app, entry);
    }

    testWidgets('locking keeps unsaved changes in a new file next to the note', (
      tester,
    ) async {
      final (backend, app, entry) = await editing(tester);

      await app.lockVault(reason: 'Auto-locked after inactivity.');
      await tester.pumpAndSettle();

      final draft = backend.entries.singleWhere((e) => e.id != entry.id);
      expect(draft.name, 'Notes/journal (unsaved changes).md');
      expect(backend.fakeTextFiles[draft.id], 'Not saved yet');
      expect(
        backend.fakeTextFiles[entry.id],
        '# Secret Title\n\nAlpha beta alpha.',
        reason: 'the note stays as it was saved',
      );
      expect(app.statusBanner, startsWith('Auto-locked after inactivity.'));
      expect(app.statusBanner, contains('in a new file next to it'));
      expect(app.statusBanner, isNot(contains('journal')));
      expect(backend.unlocked, isFalse);
      expect(find.textContaining('Not saved yet'), findsNothing);
    });

    testWidgets('locking goes on when unsaved changes cannot be kept', (
      tester,
    ) async {
      final (backend, app, _) = await editing(tester);
      backend.textWritesHang = true;

      final locked = app.lockVault();
      await tester.pump(PyxisAppController.kKeepUnsavedLimit);
      await locked;
      await tester.pumpAndSettle();

      expect(backend.unlocked, isFalse);
      expect(app.statusBanner, contains('could not be kept'));
      expect(find.text('ROOT'), findsOneWidget);
    });

    testWidgets('the panic lock does not wait for unsaved changes', (
      tester,
    ) async {
      final (backend, app, _) = await editing(tester);

      await app.lockVault(keepUnsaved: false);
      await tester.pumpAndSettle();

      expect(backend.unlocked, isFalse);
      expect(backend.entries, hasLength(1));
    });

    testWidgets('a note without changes leaves no file behind on lock', (
      tester,
    ) async {
      final (backend, app, _) = await editing(tester);
      await tester.tap(find.widgetWithText(FilledButton, 'Save'));
      await tester.pumpAndSettle();
      await tester.pump(const Duration(seconds: 3));

      await app.lockVault();
      await tester.pumpAndSettle();
      expect(backend.entries, hasLength(1));
      expect(app.statusBanner, isNull);
    });

    testWidgets('the kept file goes away once the note is saved', (tester) async {
      final (backend, app, entry) = await editing(tester);
      // The phone app keeps the changes when it is left, too. Here the vault
      // is still open when the user comes back.
      await app.keepUnsavedWorkForTest();
      expect(backend.entries, hasLength(2));

      await tester.tap(find.widgetWithText(FilledButton, 'Save'));
      await tester.pumpAndSettle();
      await tester.pump(const Duration(seconds: 3));
      expect(backend.entries.map((e) => e.id), [entry.id]);
      expect(backend.fakeTextFiles[entry.id], 'Not saved yet');
    });

    testWidgets('VaultShell + Add menu creates a new text note and opens callback', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      FfiEntryInfo? openedEntry;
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
              }) => openedEntry = e,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byTooltip('Add to vault'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('New text note…'));
      await tester.pumpAndSettle();

      await tester.enterText(find.widgetWithText(TextField, 'File name'), 'scratch');
      await tester.tap(find.widgetWithText(FilledButton, 'Create'));
      await tester.pumpAndSettle();

      expect(openedEntry, isNotNull);
      expect(openedEntry!.name, 'scratch.md');
      expect(openedEntry!.kind, 'text');
    });
  });
}
