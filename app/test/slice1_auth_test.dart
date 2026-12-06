import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/kdf_text.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/auth_screens.dart';
import 'package:pyxis/features/auth/idle_controller.dart';

import 'fake_backend.dart';

void main() {
  group('Slice 1 pure logic (idle, KDF, wipe, errors, formatting)', () {
    test('idlePhase handles off, idle, warn, lock, and backward clock jumps', () {
      expect(idlePhase(1000, 0, 0).phase, IdlePhase.off);
      expect(idlePhase(10000, 0, 5).phase, IdlePhase.idle);
      expect(idlePhase(5 * 60000 - 20000, 0, 5).phase, IdlePhase.warn);
      expect(idlePhase(5 * 60000, 0, 5).phase, IdlePhase.lock);
      // Clock jumped backward -> never locks
      expect(idlePhase(1000, 50000, 1).phase, IdlePhase.idle);
      expect(formatCountdown(42000), '0:42');
      expect(formatCountdown(90100), '1:31');
    });

    test('keepsAwake respects busy and playbackKeepsUnlocked', () {
      expect(keepsAwake(busy: true, playing: false, playbackKeepsUnlocked: false), isTrue);
      expect(keepsAwake(busy: false, playing: true, playbackKeepsUnlocked: true), isTrue);
      expect(keepsAwake(busy: false, playing: true, playbackKeepsUnlocked: false), isFalse);
      expect(keepsAwake(busy: false, playing: false, playbackKeepsUnlocked: true), isFalse);
    });

    test('kWipeWarning matches pyxis_core::wipe::LIMITS_WARNING verbatim', () {
      final wipeRs = File('../crates/pyxis-core/src/wipe.rs').readAsStringSync();
      final match = RegExp(
        r'pub const LIMITS_WARNING: &str = "([\s\S]*?)";',
      ).firstMatch(wipeRs);
      expect(match, isNotNull);
      final rustText = match!.group(1)!.replaceAll(RegExp(r'\\\r?\n\s*'), '');
      expect(kWipeWarning, rustText);
    });

    test('formatSize, naturalCompare, and kdf_text format accurately', () {
      expect(formatSize(512), '512 B');
      expect(formatSize(2048), '2.00 KB');
      expect(naturalCompare('img2.jpg', 'img10.jpg'), lessThan(0));
      expect(estimateText(null), contains('Measuring'));
      expect(estimateText(50), contains('well under a second'));
      expect(estimateText(450), contains('0.5 s'));
      expect(
        PyxisUiError.from(
          const FfiError(
            code: 'wrong-password',
            message: 'Wrong password.',
            hint: 'Check Caps Lock.',
            detail: 'bad tag',
          ),
        ).toString(),
        'Wrong password. Check Caps Lock.',
      );
    });

    test('AutoLockController warns and auto-locks on timeout', () async {
      var now = 100000;
      var locked = false;
      final autoLock = AutoLockController(
        onAutoLock: () async => locked = true,
        nowMs: () => now,
      );
      autoLock.configure(autoLockMinutes: 1, playbackKeepsUnlocked: true);
      autoLock.setUnlocked(true);

      now += 40000; // 20s left -> warn phase
      autoLock.tick();
      expect(autoLock.isWarning, isTrue);
      expect(locked, isFalse);

      now += 25000; // expired -> auto-lock fires
      autoLock.tick();
      expect(locked, isTrue);
      autoLock.dispose();
    });
  });

  group('Slice 1 widget tests (Start, Unlock, CreateVault)', () {
    testWidgets('StartScreen shows remembered vault and opens UnlockScreen', (tester) async {
      final backend = FakePyxisBackend(
        lastVault: const FfiLastVault(path: '/home/user/Vault', name: 'Vault'),
      );
      final controller = PyxisAppController(backend);

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ListenableBuilder(
            listenable: controller,
            builder: (_, _) => switch (controller.screen) {
              AppScreen.start => StartScreen(controller: controller),
              AppScreen.unlock => UnlockScreen(controller: controller),
              AppScreen.create => CreateVaultScreen(controller: controller),
              AppScreen.vault => const Scaffold(body: Text('UNLOCKED_VAULT')),
            },
          ),
        ),
      );

      expect(find.text('Unlock Vault'), findsOneWidget);
      await tester.tap(find.text('Unlock Vault'));
      await tester.pumpAndSettle();

      expect(find.text('Unlock vault'), findsOneWidget);

      // Wrong password shows error and clears field.
      await tester.enterText(find.byType(TextField), 'wrong-pass');
      await tester.tap(find.widgetWithText(FilledButton, 'Unlock'));
      await tester.pumpAndSettle();
      expect(find.text('Wrong password.'), findsOneWidget);

      // Correct password enters vault.
      await tester.enterText(find.byType(TextField), 'correct-horse-battery');
      await tester.tap(find.widgetWithText(FilledButton, 'Unlock'));
      await tester.pumpAndSettle();
      expect(find.text('UNLOCKED_VAULT'), findsOneWidget);

      controller.dispose();
    });

    testWidgets('CreateVaultScreen validates password length and creates vault', (tester) async {
      final backend = FakePyxisBackend();
      final controller = PyxisAppController(backend);
      await controller.pickFolderForNewOrExisting();

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ListenableBuilder(
            listenable: controller,
            builder: (_, _) => controller.screen == AppScreen.create
                ? CreateVaultScreen(controller: controller)
                : const Scaffold(body: Text('CREATED_OK')),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Create new vault'), findsOneWidget);
      expect(find.textContaining('64 MiB memory'), findsOneWidget);

      final fields = find.byType(TextField);
      await tester.enterText(fields.at(0), 'short');
      await tester.enterText(fields.at(1), 'short');
      await tester.tap(find.widgetWithText(FilledButton, 'Create vault'));
      await tester.pumpAndSettle();
      expect(find.textContaining('at least 8 characters'), findsOneWidget);

      await tester.enterText(fields.at(0), 'my-strong-passphrase');
      await tester.enterText(fields.at(1), 'my-strong-passphrase');
      await tester.tap(find.widgetWithText(FilledButton, 'Create vault'));
      await tester.pumpAndSettle();
      expect(find.text('CREATED_OK'), findsOneWidget);

      controller.dispose();
    });

    testWidgets('Android StartScreen opens vault from folder via pickVault and creates vault in external folder', (tester) async {
      final backend = FakePyxisBackend(platform: 'android');
      final controller = PyxisAppController(backend);

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ListenableBuilder(
            listenable: controller,
            builder: (_, _) => switch (controller.screen) {
              AppScreen.start => StartScreen(controller: controller),
              AppScreen.unlock => UnlockScreen(controller: controller),
              AppScreen.create => CreateVaultScreen(controller: controller),
              AppScreen.vault => const Scaffold(body: Text('MOBILE_UNLOCKED')),
            },
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Open existing vault from any device folder (calls pickVault, NOT pickFolder).
      expect(find.text('Open vault from folder…'), findsOneWidget);
      await tester.tap(find.text('Open vault from folder…'));
      await tester.pumpAndSettle();
      expect(find.text('Unlock vault'), findsOneWidget);

      // Go back and create a new vault using valid place + AES-256-GCM algorithm ID.
      await tester.tap(find.byTooltip('Back'));
      await tester.pumpAndSettle();

      await tester.tap(find.text('New vault'));
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField), 'PhoneVault');
      await tester.tap(find.text('Continue'));
      await tester.pumpAndSettle();
      expect(find.text('Create new vault'), findsOneWidget);

      // Switch cipher to AES-256-GCM and submit.
      await tester.tap(find.text('XChaCha20-Poly1305 (default)'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('AES-256-GCM').last);
      await tester.pumpAndSettle();

      final fields = find.byType(TextField);
      await tester.enterText(fields.at(0), 'mobile-strong-passphrase');
      await tester.enterText(fields.at(1), 'mobile-strong-passphrase');
      await tester.tap(find.widgetWithText(FilledButton, 'Create vault'));
      await tester.pumpAndSettle();
      expect(find.text('MOBILE_UNLOCKED'), findsOneWidget);

      controller.dispose();
    });
  });
}
