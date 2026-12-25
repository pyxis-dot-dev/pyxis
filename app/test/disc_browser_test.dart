import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/features/browser/vault_tree.dart';
import 'package:pyxis/features/disc/disc_browser.dart';
import 'package:pyxis/features/player/video_player_screen.dart';

import 'fake_backend.dart';

final _iso = FfiEntryInfo(
  id: 'cccccccccccccccccccccccccccccccc',
  name: 'Backups/Holiday.iso',
  size: BigInt.from(2 << 20),
  kind: 'disc',
  tags: const [],
);

void main() {
  Future<(FakePyxisBackend, PyxisAppController, BrowserController)> setUpVault(
    WidgetTester tester,
  ) async {
    tester.view.physicalSize = const Size(1200, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });
    final backend = FakePyxisBackend(initialEntries: [_iso]);
    final app = PyxisAppController(backend);
    await app.pickExistingVault();
    await app.unlockWithPassword('correct-horse-battery');
    final browser = BrowserController(app);
    addTearDown(() async {
      browser.dispose();
      app.dispose();
      await backend.shutdown();
    });
    return (backend, app, browser);
  }

  Future<void> pumpBrowser(
    WidgetTester tester,
    PyxisAppController app,
    BrowserController browser,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPyxisTheme(),
        home: Builder(
          builder: (ctx) => Scaffold(
            body: Center(
              child: ElevatedButton(
                onPressed: () => Navigator.of(ctx).push(
                  MaterialPageRoute<void>(
                    builder: (_) => DiscBrowserScreen(
                      app: app,
                      browser: browser,
                      entry: _iso,
                    ),
                  ),
                ),
                child: const Text('OPEN_DISC'),
              ),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('OPEN_DISC'));
    await tester.pumpAndSettle();
  }

  group('Disc browser', () {
    testWidgets('the vault shell routes .iso entries to the disc browser', (
      tester,
    ) async {
      final (_, app, browser) = await setUpVault(tester);
      browser.setViewMode(ViewMode.list);
      FfiEntryInfo? opened;
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ListenableBuilder(
            listenable: Listenable.merge([app, browser]),
            builder: (_, _) => VaultShell(
              app: app,
              browser: browser,
              onOpenDisc: (e) => opened = e,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      browser.navigateTo('Backups');
      await tester.pumpAndSettle();
      await tester.tap(find.text('Holiday.iso'));
      await tester.pumpAndSettle();
      expect(opened?.id, _iso.id);
      expect(discIconFor('disc'), 'disc');
    });

    testWidgets(
      'shows the volume, browses folders, previews text, refuses unsafe '
      'names, and has no export',
      (tester) async {
        final (backend, app, browser) = await setUpVault(tester);
        await pumpBrowser(tester, app, browser);

        expect(find.text('HOLIDAY_2026'), findsOneWidget);
        expect(find.text('Joliet names'), findsOneWidget);
        expect(find.text('1 item not shown'), findsOneWidget);
        expect(find.text('photo.jpg'), findsOneWidget);
        expect(find.textContaining('Export'), findsNothing);
        expect(find.byTooltip('Export PDF'), findsNothing);

        // A refused name says why and opens nothing.
        await tester.tap(find.text('CON'));
        await tester.pump();
        expect(find.text('Unsafe name.'), findsWidgets);

        // Archives and the like still need extracting first.
        await tester.tap(find.text('backup.zip'));
        await tester.pump();
        expect(
          find.text('Extract "backup.zip" to the vault to open it.'),
          findsOneWidget,
        );
        expect(find.byKey(const Key('disc-dvd')), findsNothing);

        await tester.tap(find.text('docs'));
        await tester.pumpAndSettle();
        expect(backend.discFoldersListed, [1]);
        expect(find.text('readme.md'), findsOneWidget);

        await tester.tap(find.text('readme.md'));
        await tester.pumpAndSettle();
        expect(find.text('Hello disc'), findsOneWidget);
        await tester.pageBack();
        await tester.pumpAndSettle();

        // Breadcrumb back to the root.
        await tester.tap(find.widgetWithText(TextButton, 'Disc'));
        await tester.pumpAndSettle();
        expect(find.text('photo.jpg'), findsOneWidget);

        // Leaving the screen closes the disc handle.
        await tester.pageBack();
        await tester.pumpAndSettle();
        expect(find.text('OPEN_DISC'), findsOneWidget);
        expect(backend.closedDiscTokens, [FakePyxisBackend.fakeDiscToken]);
      },
    );

    testWidgets('pictures are wiped from RAM when the preview closes', (
      tester,
    ) async {
      final (backend, app, browser) = await setUpVault(tester);
      await pumpBrowser(tester, app, browser);

      await tester.tap(find.text('photo.jpg'));
      await tester.pumpAndSettle();
      final bytes = backend.lastDiscImageBytes!;
      expect(bytes.any((b) => b != 0), isTrue);
      expect(find.byType(Image), findsOneWidget);

      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(bytes.every((b) => b == 0), isTrue);
    });

    testWidgets('videos play from the disc, with no export or thumbnails', (
      tester,
    ) async {
      final (_, app, browser) = await setUpVault(tester);
      await pumpBrowser(tester, app, browser);

      await tester.tap(find.text('movie.mp4'));
      await tester.pumpAndSettle();
      final player = tester.widget<VideoPlayerScreen>(
        find.byType(VideoPlayerScreen),
      );
      expect(player.disc!.entryId, _iso.id);
      expect(player.disc!.token, FakePyxisBackend.fakeDiscToken);
      expect(player.disc!.videos.single.id, '5');
      expect(player.disc!.fileNameOf(player.entry), 'movie.mp4');
      expect(find.byTooltip('Export'), findsNothing);
      expect(find.byTooltip('Save current frame as thumbnail'), findsNothing);

      // Lock leaves neither the player nor the disc browser behind.
      await app.lockVault();
      await tester.pumpAndSettle();
      expect(find.byType(VideoPlayerScreen), findsNothing);
      expect(find.text('OPEN_DISC'), findsOneWidget);
    });

    testWidgets('a DVD plays its longest title, or any title from the menu', (
      tester,
    ) async {
      final (backend, app, browser) = await setUpVault(tester);
      FfiDvdTitle title(int seconds) => FfiDvdTitle(
        seconds: seconds,
        chapters: seconds ~/ 300,
        bytes: BigInt.from(seconds * 1000),
      );
      backend.discDvd = FfiDiscDvd(
        titles: [title(90), title(6723), title(600)],
        copyProtected: false,
      );
      await pumpBrowser(tester, app, browser);
      expect(find.text('1:52:03 · 22 chapters · 3 titles'), findsOneWidget);

      VideoPlayerScreen player() =>
          tester.widget<VideoPlayerScreen>(find.byType(VideoPlayerScreen));
      await tester.tap(find.byKey(const Key('disc-dvd-play')));
      await tester.pumpAndSettle();
      expect(player().entry.id, 't1');
      expect(player().disc!.fileNameOf(player().entry), 'title.vob');
      expect(find.text('Title 2 · 1:52:03'), findsWidgets);
      expect(find.textContaining('2 / 3'), findsOneWidget);
      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('disc-dvd-titles')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Title 3 · 10:00'));
      await tester.pumpAndSettle();
      expect(player().entry.id, 't2');
    });

    testWidgets('a copy-protected DVD says so and offers no playback', (
      tester,
    ) async {
      final (backend, app, browser) = await setUpVault(tester);
      backend.discDvd = FfiDiscDvd(
        titles: [
          FfiDvdTitle(seconds: 6000, chapters: 20, bytes: BigInt.from(1 << 30)),
        ],
        copyProtected: true,
      );
      await pumpBrowser(tester, app, browser);
      expect(find.textContaining('copy-protected (CSS)'), findsOneWidget);
      expect(find.byKey(const Key('disc-dvd-play')), findsNothing);
      expect(find.byKey(const Key('disc-dvd-titles')), findsNothing);
    });

    testWidgets('PDFs open in the PDF viewer without an export button', (
      tester,
    ) async {
      final (backend, app, browser) = await setUpVault(tester);
      await pumpBrowser(tester, app, browser);

      await tester.tap(find.text('manual.pdf'));
      await tester.pumpAndSettle();
      expect(find.text('1 / 2'), findsOneWidget);
      expect(find.byTooltip('Export PDF'), findsNothing);

      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(backend.closedPdfTokens, contains('fake-pdf-tok-disc-4'));
    });

    testWidgets('extracts the whole disc or a selection into the vault', (
      tester,
    ) async {
      final (backend, app, browser) = await setUpVault(tester);
      await pumpBrowser(tester, app, browser);

      await tester.tap(find.text('Extract all to vault…'));
      await tester.pumpAndSettle();
      expect(find.text('Extract from Holiday.iso'), findsOneWidget);
      await tester.tap(find.byKey(const Key('disc-extract-confirm')));
      await tester.pumpAndSettle();

      final all = backend.lastDiscExtractRequest!;
      expect(all.items, isEmpty);
      expect(all.destFolder, 'Backups');
      expect(all.createSubfolder, isTrue);
      expect(all.conflictMode, FfiConflictMode.keepBoth);
      expect(
        browser.toast,
        'Extracted 4 files into "Backups/holiday/" (1 skipped).',
      );

      // Select one picture and extract only it, flat.
      await tester.tap(
        find.descendant(
          of: find.byKey(const ValueKey('disc-member-2')),
          matching: find.byType(Checkbox),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Extract 1 to vault…'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Extract into a new subfolder'));
      await tester.tap(find.byKey(const Key('disc-extract-confirm')));
      await tester.pumpAndSettle();

      final one = backend.lastDiscExtractRequest!;
      expect(one.items, [2]);
      expect(one.createSubfolder, isFalse);
      expect(find.text('Extract all to vault…'), findsOneWidget);
    });

    testWidgets('a read-only vault offers no extraction', (tester) async {
      final (backend, app, browser) = await setUpVault(tester);
      backend.readOnly = true;
      await app.refreshVault();
      await pumpBrowser(tester, app, browser);
      expect(find.text('photo.jpg'), findsOneWidget);
      expect(find.byKey(const Key('disc-extract')), findsNothing);
      expect(find.byType(Checkbox), findsNothing);
    });

    testWidgets('locking the vault pops the browser', (tester) async {
      final (backend, app, browser) = await setUpVault(tester);
      await pumpBrowser(tester, app, browser);
      await tester.tap(find.text('docs'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('readme.md'));
      await tester.pumpAndSettle();

      await app.lockVault();
      await tester.pumpAndSettle();
      expect(find.text('OPEN_DISC'), findsOneWidget);
      expect(find.text('Hello disc'), findsNothing);
      expect(backend.discOpen, isFalse);
    });
  });
}
