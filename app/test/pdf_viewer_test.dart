import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/viewer/pdf_viewer.dart';

import 'fake_backend.dart';

void main() {
  Future<PyxisAppController> unlockWith(FakePyxisBackend backend) async {
    final app = PyxisAppController(backend);
    await app.pickExistingVault();
    await app.unlockWithPassword('correct-horse-battery');
    return app;
  }

  group('PdfPageByteCache security & LRU behavior', () {
    test('zero-fills buffers on eviction and clear', () {
      final cache = PdfPageByteCache(maxPages: 2, maxBytes: 1024);
      final p0 = Uint8List.fromList([1, 2, 3, 4]);
      final p1 = Uint8List.fromList([5, 6, 7, 8]);
      final p2 = Uint8List.fromList([9, 10, 11, 12]);

      cache.put('p0', p0);
      cache.put('p1', p1);
      expect(cache.length, 2);

      // Overwriting an existing key zeroes the replaced buffer.
      final p0Replacement = Uint8List.fromList([21, 22, 23, 24]);
      cache.put('p0', p0Replacement);
      expect(p0.every((b) => b == 0), isTrue);

      // Oversized entry exceeding maxBytes is rejected without evicting valid entries.
      final oversized = Uint8List(2048)..fillRange(0, 2048, 7);
      cache.put('huge', oversized);
      expect(cache.get('huge'), isNull);
      expect(cache.length, 2);
      expect(cache.totalBytes, 8);

      // Evicts oldest (p1) and zeroes its bytes.
      cache.put('p2', p2);
      expect(cache.length, 2);
      expect(p1.every((b) => b == 0), isTrue);
      expect(cache.get('p1'), isNull);

      final genBefore = cache.generation;
      cache.clear(clearFlutterImageCache: false);
      expect(cache.length, 0);
      expect(cache.totalBytes, 0);
      expect(cache.generation, greaterThan(genBefore));
      expect(p0Replacement.every((b) => b == 0), isTrue);
      expect(p2.every((b) => b == 0), isTrue);
    });
  });

  group('PdfViewerScreen widget tests', () {
    testWidgets(
      'opens plain PDF, navigates pages, searches text, and closes/pops on vault Lock',
      (tester) async {
        tester.view.physicalSize = const Size(1200, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final pdfEntry = FfiEntryInfo(
          id: 'dddddddddddddddddddddddddddddddd',
          name: 'Docs/handbook.pdf',
          size: BigInt.from(4096),
          kind: 'pdf',
          tags: const [],
        );
        final backend = FakePyxisBackend(initialEntries: [pdfEntry])
          ..fakePdfPageCount = 3
          ..fakePdfSearchHits = const [
            FfiPdfSearchHit(
              pageIndex: 2,
              matchCount: 1,
              snippet: '…found quantum on page 3…',
            ),
          ];

        final app = await unlockWith(backend);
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
                              PdfViewerScreen(app: app, entry: pdfEntry),
                        ),
                      );
                    },
                    child: const Text('OPEN_PDF'),
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.text('OPEN_PDF'));
        await tester.pumpAndSettle();

        expect(find.text('handbook.pdf'), findsOneWidget);
        expect(find.text('1 / 3'), findsOneWidget);
        expect(backend.pdfRenderCount, greaterThanOrEqualTo(1));

        // Navigate forward via Next page button.
        await tester.tap(find.byTooltip('Next page'));
        await tester.pumpAndSettle();
        expect(find.text('2 / 3'), findsOneWidget);

        // Open in-vault search bar, search, and jump to page 3.
        await tester.tap(find.byTooltip('Search inside PDF'));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byType(TextField).first,
          'quantum',
        );
        await tester.tap(find.widgetWithText(FilledButton, 'Find'));
        await tester.pumpAndSettle();
        expect(find.text('Page 3 (1)'), findsOneWidget);
        expect(find.text('3 / 3'), findsOneWidget);

        // Locking the vault immediately closes the Rust PDF session and pops viewer.
        await app.lockVault();
        await tester.pumpAndSettle();

        expect(find.text('OPEN_PDF'), findsOneWidget);
        expect(
          backend.closedPdfTokens,
          contains('fake-pdf-tok-${pdfEntry.id}'),
        );
      },
    );

    testWidgets(
      'prompts for password on encrypted PDF, retries on wrong password, and unlocks on right password',
      (tester) async {
        tester.view.physicalSize = const Size(1200, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final pdfEntry = FfiEntryInfo(
          id: 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
          name: 'tax-return.pdf',
          size: BigInt.from(8192),
          kind: 'pdf',
          tags: const [],
        );
        final backend = FakePyxisBackend(initialEntries: [pdfEntry])
          ..fakePdfPassword = 'pdf-secret-42'
          ..fakePdfPageCount = 2;

        final app = await unlockWith(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: PdfViewerScreen(app: app, entry: pdfEntry),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('Password-protected PDF'), findsOneWidget);

        // Wrong password displays error inline and keeps prompt open.
        await tester.enterText(
          find.widgetWithText(TextField, 'PDF password'),
          'wrong-pw',
        );
        await tester.tap(find.widgetWithText(FilledButton, 'Unlock PDF'));
        await tester.pumpAndSettle();
        expect(find.text('Wrong PDF password.'), findsOneWidget);
        expect(find.text('Password-protected PDF'), findsOneWidget);

        // Correct password opens the document and shows page indicator.
        await tester.enterText(
          find.widgetWithText(TextField, 'PDF password'),
          'pdf-secret-42',
        );
        await tester.tap(find.widgetWithText(FilledButton, 'Unlock PDF'));
        await tester.pumpAndSettle();

        expect(find.text('Password-protected PDF'), findsNothing);
        expect(find.text('1 / 2'), findsOneWidget);
      },
    );

    FfiEntryInfo pdfNamed(String name) => FfiEntryInfo(
      id: name.padRight(32, '0'),
      name: '$name.pdf',
      size: BigInt.from(400 * 1024 * 1024),
      kind: 'pdf',
      tags: const [],
    );

    Widget viewerOf(PyxisAppController app, FfiEntryInfo entry) =>
        PdfViewerScreen(key: ValueKey(entry.id), app: app, entry: entry);

    testWidgets('leaving while a PDF is still opening stops it', (
      tester,
    ) async {
      final opening = Completer<void>();
      final backend = FakePyxisBackend()..fakePdfOpening = opening;
      final app = await unlockWith(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: viewerOf(app, pdfNamed('a')),
        ),
      );
      await tester.pump();
      expect(find.text('Decrypting PDF in memory…'), findsOneWidget);
      expect(backend.closedPdfTokens, isEmpty);

      await tester.pumpWidget(const SizedBox());
      expect(backend.closedPdfTokens, [null]);

      // If it opened all the same, it is closed by its token.
      opening.complete();
      await tester.pumpAndSettle();
      expect(backend.closedPdfTokens, [null, startsWith('fake-pdf-tok-a')]);
    });

    testWidgets('a viewer that goes away late does not stop the next one', (
      tester,
    ) async {
      final opening = Completer<void>();
      final backend = FakePyxisBackend()..fakePdfOpening = opening;
      final app = await unlockWith(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });
      Widget screen(List<String> names) => MaterialApp(
        theme: buildPyxisTheme(),
        home: Stack(
          children: [for (final n in names) viewerOf(app, pdfNamed(n))],
        ),
      );

      await tester.pumpWidget(screen(['a']));
      await tester.pumpWidget(screen(['a', 'b']));
      await tester.pumpWidget(screen(['b']));
      expect(backend.closedPdfTokens, isEmpty);

      opening.complete();
      await tester.pumpAndSettle();
      expect(find.text('b.pdf'), findsOneWidget);
      expect(find.text('1 / 2'), findsOneWidget);
    });

    testWidgets('says so when a PDF was closed because memory ran out', (
      tester,
    ) async {
      const message = 'This PDF was closed because memory ran out.';
      final backend = FakePyxisBackend()
        ..fakePdfRenderError = const FfiError(
          code: 'not-enough-memory',
          message: message,
          hint: '',
          detail: '',
        );
      final app = await unlockWith(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: viewerOf(app, pdfNamed('a')),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text(message), findsOneWidget);
      expect(find.text('Back to vault'), findsOneWidget);
      expect(find.byType(PageView), findsNothing);
    });
  });
}
