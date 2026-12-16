import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/secure_clipboard.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/auth_screens.dart';
import 'package:pyxis/features/settings/recovery_dialogs.dart';
import 'package:pyxis/features/settings/settings_screen.dart';

import 'fake_backend.dart';

void main() {
  group('SecureClipboardController', () {
    testWidgets('auto-clears copied sensitive text after 30s countdown', (
      tester,
    ) async {
      String? osClipboard;
      final clip = SecureClipboardController(
        reader: () async => osClipboard,
        writer: (v) async => osClipboard = v,
      );
      addTearDown(clip.dispose);

      await clip.copySensitive('PYXIS-SECRET-KEY');
      expect(osClipboard, 'PYXIS-SECRET-KEY');
      expect(clip.remainingSeconds, 30);
      expect(clip.isActive, isTrue);

      await tester.pump(const Duration(seconds: 10));
      expect(clip.remainingSeconds, 20);
      expect(osClipboard, 'PYXIS-SECRET-KEY');

      await tester.pump(const Duration(seconds: 20));
      await tester.pump();
      expect(clip.isActive, isFalse);
      expect(clip.remainingSeconds, isNull);
      expect(osClipboard, '');
    });

    testWidgets('does not overwrite unrelated clipboard contents on expiry', (
      tester,
    ) async {
      String? osClipboard;
      final clip = SecureClipboardController(
        reader: () async => osClipboard,
        writer: (v) async => osClipboard = v,
      );
      addTearDown(clip.dispose);

      await clip.copySensitive('secret-snippet', ttl: const Duration(seconds: 2));
      expect(osClipboard, 'secret-snippet');

      // User copies something else before expiry.
      osClipboard = 'grocery list';
      await tester.pump(const Duration(seconds: 3));
      await tester.pump();

      expect(clip.isActive, isFalse);
      expect(osClipboard, 'grocery list');
    });

    test('lockVault immediately wipes sensitive clipboard', () async {
      String? osClipboard;
      final clip = SecureClipboardController(
        reader: () async => osClipboard,
        writer: (v) async => osClipboard = v,
      );
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend, secureClipboard: clip);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      await app.secureClipboard.copySensitive('sensitive-note');
      expect(osClipboard, 'sensitive-note');

      await app.lockVault();
      expect(osClipboard, '');
      expect(app.secureClipboard.isActive, isFalse);
    });

    testWidgets(
      'clearNow during in-flight copySensitive wipes clipboard and does not arm timer',
      (tester) async {
        String? osClipboard;
        final writeGate = Completer<void>();
        final clip = SecureClipboardController(
          reader: () async => osClipboard,
          writer: (v) async {
            if (v == 'in-flight-secret') {
              await writeGate.future;
            }
            osClipboard = v;
          },
        );
        addTearDown(clip.dispose);

        // Start copySensitive; write is suspended on writeGate.
        final copyFuture = clip.copySensitive(
          'in-flight-secret',
          ttl: const Duration(seconds: 5),
        );

        // Vault locks while the clipboard write is still pending.
        await clip.clearNow();

        // Now the OS clipboard write finishes after lock.
        writeGate.complete();
        await copyFuture;

        expect(osClipboard, '');
        expect(clip.isActive, isFalse);
        expect(clip.remainingSeconds, isNull);

        // Ensure no stale timer was armed after lock.
        osClipboard = 'user-copied-after-lock';
        await tester.pump(const Duration(seconds: 10));
        expect(osClipboard, 'user-copied-after-lock');
      },
    );

    test('dispose best-effort clears sensitive clipboard without touching unrelated content', () async {
      String? osClipboard;
      final clip = SecureClipboardController(
        reader: () async => osClipboard,
        writer: (v) async => osClipboard = v,
      );

      await clip.copySensitive('secret-before-dispose');
      expect(osClipboard, 'secret-before-dispose');

      clip.dispose();
      await Future<void>.delayed(Duration.zero);
      expect(osClipboard, '');

      // Unrelated clipboard content must be preserved on dispose.
      final clip2 = SecureClipboardController(
        reader: () async => osClipboard,
        writer: (v) async => osClipboard = v,
      );
      await clip2.copySensitive('another-secret');
      osClipboard = 'unrelated-text';
      clip2.dispose();
      await Future<void>.delayed(Duration.zero);
      expect(osClipboard, 'unrelated-text');
    });

    test('PyxisAppController.dispose clears sensitive clipboard before disposing', () async {
      String? osClipboard;
      final clip = SecureClipboardController(
        reader: () async => osClipboard,
        writer: (v) async => osClipboard = v,
      );
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend, secureClipboard: clip);
      addTearDown(backend.shutdown);

      await app.secureClipboard.copySensitive('secret-on-app-dispose');
      expect(osClipboard, 'secret-on-app-dispose');

      app.dispose();
      await Future<void>.delayed(Duration.zero);
      expect(osClipboard, '');
    });
  });

  group('Recovery key formatting', () {
    test('formatRecoveryKeyRows splits 14 Crockford groups into two rows', () {
      const key =
          'PYXIS-0001-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-JJJJ-KKKK-MMMM-NNNN-PPPP';
      final rows = formatRecoveryKeyRows(key);
      expect(rows, hasLength(2));
      expect(rows[0], 'PYXIS-0001-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF');
      expect(rows[1], 'GGGG-HHHH-JJJJ-KKKK-MMMM-NNNN-PPPP');
    });

    testWidgets(
      'showRecoveryKeyRevealDialog renders key non-selectably and copies via SecureClipboardController',
      (tester) async {
        const key =
            'PYXIS-0001-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-JJJJ-KKKK-MMMM-NNNN-PPPP';
        String? osClipboard;
        final clip = SecureClipboardController(
          reader: () async => osClipboard,
          writer: (v) async => osClipboard = v,
        );
        final backend = FakePyxisBackend();
        final app = PyxisAppController(backend, secureClipboard: clip);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: Builder(
              builder: (ctx) => Scaffold(
                body: TextButton(
                  onPressed: () => showRecoveryKeyRevealDialog(
                    ctx,
                    app: app,
                    recoveryKey: key,
                  ),
                  child: const Text('Open'),
                ),
              ),
            ),
          ),
        );
        await tester.tap(find.text('Open'));
        await tester.pumpAndSettle();

        // Must not expose SelectableText (which bypasses SecureClipboardController).
        expect(find.byType(SelectableText), findsNothing);
        expect(
          find.text(formatRecoveryKeyRows(key).join('\n')),
          findsOneWidget,
        );

        // Copying through the button uses SecureClipboardController with 30s TTL.
        await tester.tap(find.text('Copy (auto-clears in 30s)'));
        await tester.pump();
        expect(osClipboard, key);
        expect(app.secureClipboard.isActive, isTrue);

        // Dismiss cleanly.
        await tester.tap(
          find.text('I have saved this recovery key somewhere safe'),
        );
        await tester.pump();
        await tester.tap(find.text('Done'));
        await tester.pumpAndSettle();
      },
    );
  });

  group('CreateVaultScreen & UnlockScreen Phase 3 flows', () {
    testWidgets('CreateVaultScreen attaches optional keyfile 2FA', (
      tester,
    ) async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await app.pickFolderForNewOrExisting();
      expect(app.screen, AppScreen.create);

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: CreateVaultScreen(controller: app),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Optional Keyfile 2FA'), findsOneWidget);
      await tester.ensureVisible(find.text('Generate keyfile…'));
      await tester.tap(find.text('Generate keyfile…'));
      await tester.pumpAndSettle();

      expect(find.text('vault.key'), findsOneWidget);

      await tester.enterText(find.byType(TextField).at(0), 'my-strong-pass');
      await tester.enterText(find.byType(TextField).at(1), 'my-strong-pass');
      await tester.ensureVisible(find.text('Create vault'));
      await tester.tap(find.text('Create vault'));
      await tester.pumpAndSettle();

      expect(app.screen, AppScreen.vault);
      expect(backend.requiresKeyfile, isTrue);
      expect(backend.activeKeyfile, 'vault.key');
      await app.lockVault();
    });

    testWidgets(
      'UnlockScreen prompts for keyfile 2FA and supports Recovery Key emergency unlock',
      (tester) async {
        final backend = FakePyxisBackend()
          ..requiresKeyfile = true
          ..activeKeyfile = 'usb.key'
          ..hasRecoveryKey = true
          ..activeRecoveryKey =
              'PYXIS-0001-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-JJJJ-KKKK-MMMM-NNNN-PPPP';
        final app = PyxisAppController(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await app.pickExistingVault();
        expect(app.screen, AppScreen.unlock);

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: UnlockScreen(controller: app),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('Keyfile required (2FA)'), findsOneWidget);
        expect(find.text('Unlock with Recovery Key…'), findsOneWidget);

        // Open emergency Recovery Key unlock dialog and reset password.
        await tester.ensureVisible(find.text('Unlock with Recovery Key…'));
        await tester.tap(find.text('Unlock with Recovery Key…'));
        await tester.pumpAndSettle();

        expect(find.text('Unlock with Recovery Key'), findsOneWidget);
        final dialogFields = find.descendant(
          of: find.byType(AlertDialog),
          matching: find.byType(TextField),
        );
        await tester.enterText(
          dialogFields.at(0),
          backend.activeRecoveryKey!,
        );
        await tester.enterText(dialogFields.at(1), 'brand-new-passphrase');
        await tester.enterText(dialogFields.at(2), 'brand-new-passphrase');
        await tester.tap(find.text('Reset password & unlock'));
        await tester.pumpAndSettle();

        expect(app.screen, AppScreen.vault);
        expect(backend.password, 'brand-new-passphrase');
        // Recovery key revoked by default (checkbox unchecked) and lost keyfile cleared.
        expect(backend.hasRecoveryKey, isFalse);
        expect(backend.requiresKeyfile, isFalse);
        await app.lockVault();
      },
    );
  });

  group('SettingsScreen Phase 3 controls', () {
    testWidgets(
      'displays mlock status, generates & removes recovery key, and enables keyfile 2FA',
      (tester) async {
        String? osClipboard;
        final clip = SecureClipboardController(
          reader: () async => osClipboard,
          writer: (v) async => osClipboard = v,
        );
        final backend = FakePyxisBackend()..memoryLocked = true;
        final app = PyxisAppController(backend, secureClipboard: clip);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await app.pickExistingVault();
        await app.unlockWithPassword('correct-horse-battery');

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: SettingsScreen(app: app),
          ),
        );
        await tester.pumpAndSettle();

        // Scroll to Recovery Key card and generate a recovery key.
        final genBtn = find.text('Generate recovery key…');
        await tester.scrollUntilVisible(
          genBtn,
          250,
          scrollable: find.byType(Scrollable).first,
        );
        await tester.ensureVisible(genBtn);
        await tester.pumpAndSettle();
        expect(find.text('Status: Not enabled (off by default)'), findsOneWidget);
        await tester.tap(genBtn);
        await tester.pumpAndSettle();

        // Enter current password in prompt dialog.
        await tester.enterText(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.byType(TextField),
          ),
          'correct-horse-battery',
        );
        await tester.tap(find.text('Generate key'));
        await tester.pumpAndSettle();

        // One-time reveal dialog appears; Done disabled until acknowledged.
        expect(find.text('Save your Recovery Key'), findsOneWidget);
        final doneBtnBefore = tester.widget<FilledButton>(
          find.widgetWithText(FilledButton, 'Done'),
        );
        expect(doneBtnBefore.onPressed, isNull);

        // Copy via 30s auto-clearing clipboard, then verify manual Clear now.
        await tester.tap(find.text('Copy (auto-clears in 30s)'));
        await tester.pump();
        expect(osClipboard, startsWith('PYXIS-0001-'));
        await tester.tap(find.text('Clear now'));
        await tester.pump();
        expect(osClipboard, '');

        // Acknowledge and dismiss.
        await tester.tap(
          find.text('I have saved this recovery key somewhere safe'),
        );
        await tester.pump();
        await tester.tap(find.text('Done'));
        await tester.pumpAndSettle();

        expect(find.text('Status: Enabled (Header v3 Slot 2)'), findsOneWidget);

        // Scroll to About Pyxis and verify mlock status.
        await tester.scrollUntilVisible(
          find.text('Master key memory lock: Active (mlock / VirtualLock)'),
          300,
          scrollable: find.byType(Scrollable).first,
        );
        expect(
          find.text('Master key memory lock: Active (mlock / VirtualLock)'),
          findsOneWidget,
        );
        await app.lockVault();
      },
    );
  });
}
