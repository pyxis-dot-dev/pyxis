import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_shell.dart';

import 'fake_backend.dart';

void main() {
  Future<(PyxisAppController, BrowserController)> unlockWith(
    FakePyxisBackend backend,
  ) async {
    final app = PyxisAppController(backend);
    await app.pickExistingVault();
    await app.unlockWithPassword('correct-horse-battery');
    final browser = BrowserController(app);
    return (app, browser);
  }

  group('In-vault archive UI flows', () {
    testWidgets(
      'Compress dialog supports ZIP/7z/RAR, ZIP filename notice, password validation, and off-by-default delete',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final backend = FakePyxisBackend(
          initialEntries: [
            FfiEntryInfo(
              id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
              name: 'report.txt',
              size: BigInt.from(1200),
              kind: 'other',
              tags: const [],
            ),
            FfiEntryInfo(
              id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
              name: 'photo.jpg',
              size: BigInt.from(4096),
              kind: 'image',
              tags: const [],
            ),
          ],
        );
        final (app, browser) = await unlockWith(backend);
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

        // Select report.txt via its checkbox and open the Compress dialog.
        browser.toggleSelect('e:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
        await tester.pumpAndSettle();

        expect(find.text('Compress'), findsOneWidget);
        expect(find.text('Extract'), findsNothing);

        await tester.tap(find.text('Compress'));
        await tester.pumpAndSettle();

        expect(find.text('Compress 1 item'), findsOneWidget);
        expect(find.text('ZIP'), findsOneWidget);
        expect(find.text('7z'), findsOneWidget);
        expect(find.text('RAR'), findsOneWidget);

        // Delete originals checkbox starts unchecked.
        final deleteTile = tester.widget<CheckboxListTile>(
          find.widgetWithText(
            CheckboxListTile,
            'Delete originals inside vault after compressing',
          ),
        );
        expect(deleteTile.value, isFalse);

        // Enter password and verify 7z header encryption checkbox appears.
        await tester.enterText(
          find.widgetWithText(TextField, 'Archive password (optional)'),
          'hunter2!',
        );
        await tester.pumpAndSettle();
        expect(
          find.text('Encrypt filenames (header encryption)'),
          findsOneWidget,
        );

        // Switching to ZIP replaces header encryption toggle with privacy notice.
        await tester.tap(find.text('ZIP'));
        await tester.pumpAndSettle();
        expect(
          find.textContaining('does not encrypt filenames'),
          findsOneWidget,
        );

        // Mismatched confirmation shows inline error and does not call backend.
        await tester.enterText(
          find.widgetWithText(TextField, 'Confirm archive password'),
          'wrong',
        );
        await tester.tap(find.widgetWithText(FilledButton, 'Compress'));
        await tester.pumpAndSettle();
        expect(find.text('Passwords do not match.'), findsOneWidget);
        expect(backend.lastCreateArchiveRequest, isNull);

        // Switch to RAR, match password, and submit.
        await tester.tap(find.text('RAR'));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.widgetWithText(TextField, 'Confirm archive password'),
          'hunter2!',
        );
        await tester.tap(find.widgetWithText(FilledButton, 'Compress'));
        await tester.pumpAndSettle();

        final req = backend.lastCreateArchiveRequest;
        expect(req, isNotNull);
        expect(req!.format, FfiArchiveFormat.rar);
        expect(req.password, 'hunter2!');
        expect(req.encryptHeaders, isTrue);
        expect(req.deleteOriginals, isFalse);
        expect(browser.toast, contains('Created "report.rar"'));
      },
    );

    testWidgets(
      'Extract dialog handles header-encrypted preview, wrong-password retry, and off-by-default archive deletion',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final archiveEntry = FfiEntryInfo(
          id: 'cccccccccccccccccccccccccccccccc',
          name: 'secret.7z',
          size: BigInt.from(8192),
          kind: 'archive',
          tags: const [],
        );
        final backend = FakePyxisBackend(initialEntries: [archiveEntry])
          ..fakeArchivePassword = 'correct-horse'
          ..fakeArchiveInspection = FfiArchiveInspection(
            format: FfiArchiveFormat.sevenZ,
            encrypted: true,
            headerEncrypted: true,
            entryCount: BigInt.zero,
            totalUncompressedBytes: BigInt.zero,
            sampleNames: const [],
            truncatedSample: false,
          );

        final (app, browser) = await unlockWith(backend);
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

        // Selecting a single archive exposes both Compress and Extract buttons.
        browser.toggleSelect('e:cccccccccccccccccccccccccccccccc');
        await tester.pumpAndSettle();
        expect(find.text('Compress'), findsOneWidget);
        expect(find.text('Extract'), findsOneWidget);

        await tester.tap(find.text('Extract'));
        await tester.pumpAndSettle();

        expect(find.text('secret.7z'), findsWidgets);
        expect(find.text('Password-protected'), findsOneWidget);
        expect(
          find.textContaining('Filenames in this archive are encrypted'),
          findsOneWidget,
        );

        // Delete archive checkbox starts unchecked.
        final deleteTile = tester.widget<CheckboxListTile>(
          find.widgetWithText(
            CheckboxListTile,
            'Delete archive inside vault after extracting',
          ),
        );
        expect(deleteTile.value, isFalse);

        // Wrong password shows inline error and keeps dialog open.
        await tester.enterText(
          find.widgetWithText(TextField, 'Archive password'),
          'bad-pass',
        );
        await tester.tap(find.widgetWithText(FilledButton, 'Extract'));
        await tester.pumpAndSettle();
        expect(find.text('Wrong archive password.'), findsOneWidget);

        // Correct password unlocks Preview and then extracts cleanly.
        await tester.enterText(
          find.widgetWithText(TextField, 'Archive password'),
          'correct-horse',
        );
        await tester.tap(find.widgetWithText(OutlinedButton, 'Preview'));
        await tester.pumpAndSettle();
        expect(find.text('doc.txt'), findsOneWidget);
        expect(find.text('photo.jpg'), findsOneWidget);

        await tester.tap(find.widgetWithText(FilledButton, 'Extract'));
        await tester.pumpAndSettle();

        final req = backend.lastExtractRequest;
        expect(req, isNotNull);
        expect(req!.entryId, archiveEntry.id);
        expect(req.password, 'correct-horse');
        expect(req.createSubfolder, isTrue);
        expect(req.conflictMode, FfiConflictMode.keepBoth);
        expect(req.deleteArchive, isFalse);
        expect(browser.toast, contains('Extracted 2 files'));
      },
    );
  });
}
