import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/backend.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/command_palette.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/features/settings/settings_screen.dart';

import 'fake_backend.dart';

/// The AppearanceScreen body's vertical ListView — the hex TextField adds a
/// second (horizontal) Scrollable, so scrolls must target this one exactly.
final Finder _verticalScroll = find.byWidgetPredicate(
  (Widget w) => w is Scrollable && w.axisDirection == AxisDirection.down,
);

void main() {
  group('Command palette fuzzy matching', () {
    test('ranks exact > prefix > boundary > substring > subsequence and rejects misses', () {
      final exact = fuzzyMatchScore('notes', 'notes')!;
      final prefix = fuzzyMatchScore('notes', 'notes.md')!;
      final boundary = fuzzyMatchScore('notes', 'my_notes.md')!;
      final sub = fuzzyMatchScore('notes', 'mynotes.md')!;
      final seq = fuzzyMatchScore('nts', 'notes.md')!;

      expect(exact, greaterThan(prefix));
      expect(prefix, greaterThan(boundary));
      expect(boundary, greaterThan(sub));
      expect(sub, greaterThan(seq));
      expect(fuzzyMatchScore('xyz', 'notes.md'), isNull);
    });
  });

  group('Command palette note search', () {
    /// Opens the palette over a page, with [search] behind it.
    Future<void> open(
      WidgetTester tester,
      Future<List<TextSearchHit>> Function(String) search,
    ) async {
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: Builder(
            builder: (ctx) => Scaffold(
              body: FilledButton(
                onPressed: () => showCommandPalette(
                  ctx,
                  items: const [],
                  searchNotes: search,
                  onOpenNoteHit: (_, _) {},
                ),
                child: const Text('OPEN'),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('OPEN'));
      await tester.pumpAndSettle();
    }

    testWidgets('says that a search failed instead of finding nothing', (
      tester,
    ) async {
      await open(
        tester,
        (_) => throw const FfiError(
          code: 'damaged',
          message: 'This page is damaged.',
          hint: '',
          detail: '',
        ),
      );
      await tester.enterText(find.byType(TextField), 'plan');
      await tester.pump(const Duration(milliseconds: 200));
      await tester.pump();
      expect(find.textContaining('could not be searched'), findsOneWidget);
      expect(find.textContaining('This page is damaged.'), findsOneWidget);
    });

    testWidgets('closing the palette stops the search that is running', (
      tester,
    ) async {
      final asked = <String>[];
      final never = Completer<List<TextSearchHit>>();
      await open(tester, (q) {
        asked.add(q);
        return q.isEmpty ? Future.value(const []) : never.future;
      });
      await tester.enterText(find.byType(TextField), 'plan');
      await tester.pump(const Duration(milliseconds: 200));
      expect(asked, ['plan']);

      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await tester.pumpAndSettle();
      expect(find.byType(TextField), findsNothing);
      expect(asked, ['plan', '']);
    });
  });

  group('Phase 1 Command Palette, Shortcuts & Theme widget tests', () {
    testWidgets('Ctrl+K opens command palette and jumps directly to a nested file or toggles AMOLED', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final noteEntry = FfiEntryInfo(
        id: '11111111111111111111111111111111',
        name: 'Journal/ideas.md',
        size: BigInt.from(42),
        kind: 'text',
        tags: const ['plans'],
      );
      final backend = FakePyxisBackend(
        initialEntries: [noteEntry],
        initialFolders: const ['Journal'],
      );
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      FfiEntryInfo? openedText;
      await tester.pumpWidget(
        ListenableBuilder(
          listenable: Listenable.merge([app, browser]),
          builder: (_, _) => MaterialApp(
            theme: buildPyxisTheme(
              darkSurface: app.darkSurface,
              accent: app.accentPreset,
            ),
            home: VaultShell(
              app: app,
              browser: browser,
              onOpenText: (
                e, {
                initialContent,
                initialLine,
                initialSearchQuery,
              }) => openedText = e,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Open command palette via desktop button.
      await tester.tap(find.textContaining('Jump'));
      await tester.pumpAndSettle();
      expect(
        find.widgetWithText(
          TextField,
          'Search files, note text, folders, #tags, or commands…',
        ),
        findsOneWidget,
      );

      // Fuzzy search for nested file and press Enter.
      await tester.enterText(
        find.widgetWithText(
          TextField,
          'Search files, note text, folders, #tags, or commands…',
        ),
        'ideas',
      );
      await tester.pump();
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pumpAndSettle();

      expect(browser.currentFolder, 'Journal');
      expect(openedText?.id, noteEntry.id);

      // Open command palette again and toggle AMOLED theme.
      await tester.tap(find.textContaining('Jump'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.widgetWithText(
          TextField,
          'Search files, note text, folders, #tags, or commands…',
        ),
        'amoled',
      );
      await tester.pump();
      await tester.tap(find.textContaining('AMOLED'));
      await tester.pumpAndSettle();

      expect(app.surfaceTheme, PyxisDarkSurface.amoled);
    });

    testWidgets('SettingsScreen toggles AMOLED pure black and accent color presets', (
      tester,
    ) async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        ListenableBuilder(
          listenable: app,
          builder: (_, _) => MaterialApp(
            theme: buildPyxisTheme(
              darkSurface: app.darkSurface,
              accent: app.accentPreset,
            ),
            home: SettingsScreen(app: app),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(app.darkSurface, PyxisDarkSurface.midnight);
      expect(app.accentPreset, PyxisAccentPreset.blue);

      await tester.tap(find.textContaining('Customize theme'));
      await tester.pumpAndSettle();
      expect(find.text('Appearance & Theme'), findsOneWidget);

      await tester.scrollUntilVisible(
        find.text('AMOLED Pure Black'),
        120,
        scrollable: _verticalScroll,
      );
      await tester.tap(find.text('AMOLED Pure Black'));
      await tester.pumpAndSettle();
      expect(app.darkSurface, PyxisDarkSurface.amoled);

      await tester.scrollUntilVisible(
        find.text('Emerald'),
        120,
        scrollable: _verticalScroll,
      );
      await tester.tap(find.text('Emerald'));
      await tester.pumpAndSettle();
      expect(app.accentPreset, PyxisAccentPreset.emerald);
    });

    testWidgets(
      'Mobile toolbar launches Command Palette bottom sheet with full-text note search and Backspace works in search bar',
      (tester) async {
        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final noteEntry = FfiEntryInfo(
          id: '22222222222222222222222222222222',
          name: 'Journal/secret-plan.md',
          size: BigInt.from(64),
          kind: 'text',
          tags: const ['plans'],
        );
        final backend = FakePyxisBackend(
          initialEntries: [noteEntry],
          initialFolders: const ['Journal'],
        );
        backend.fakeTextFiles[noteEntry.id] =
            'Line one\nHidden emerald phrase inside note\nLine three';

        final app = PyxisAppController(backend);
        await app.pickExistingVault();
        await app.unlockWithPassword('correct-horse-battery');
        final browser = BrowserController(app);
        browser.navigateTo('Journal');
        addTearDown(() async {
          browser.dispose();
          app.dispose();
          await backend.shutdown();
        });

        FfiEntryInfo? openedText;
        int? openedLine;
        String? openedQuery;

        await tester.pumpWidget(
          ListenableBuilder(
            listenable: Listenable.merge([app, browser]),
            builder: (_, _) => MaterialApp(
              theme: buildPyxisTheme(
                darkSurface: app.darkSurface,
                accent: app.accentPreset,
              ),
              home: VaultShell(
                app: app,
                browser: browser,
                onOpenText: (
                  e, {
                  initialContent,
                  initialLine,
                  initialSearchQuery,
                }) {
                  openedText = e;
                  openedLine = initialLine;
                  openedQuery = initialSearchQuery;
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Focus mobile search bar, enter text, and verify Backspace deletes
        // text instead of being swallowed by VaultShell or navigating up.
        final searchField = find.byType(TextField).first;
        await tester.tap(searchField);
        await tester.pump();
        await tester.enterText(searchField, 'emeraldx');
        await tester.pump();
        expect(browser.searchQuery, 'emeraldx');

        await tester.sendKeyEvent(LogicalKeyboardKey.backspace);
        await tester.pump();
        expect(browser.currentFolder, 'Journal');
        final searchWidget = tester.widget<TextField>(searchField);
        expect(searchWidget.controller?.text, 'emerald');
        expect(browser.searchQuery, 'emerald');

        // Tap the mobile Quick Search / Note Search button next to search bar.
        await tester.tap(
          find.byTooltip('Search inside notes, tags & commands'),
        );
        // Wait for bottom sheet + 140 ms note-search debounce.
        await tester.pumpAndSettle();
        await tester.pump(const Duration(milliseconds: 220));
        await tester.pumpAndSettle();

        // Pre-filled query searches inside encrypted note text and shows hit.
        expect(find.textContaining('Line 2:'), findsOneWidget);
        await tester.tap(find.textContaining('Line 2:'));
        await tester.pumpAndSettle();

        expect(openedText?.id, noteEntry.id);
        expect(openedLine, 2);
        expect(openedQuery, 'emerald');
      },
    );
  });
}
