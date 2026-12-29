import 'dart:async';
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
import 'package:pyxis/main.dart';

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

    test('AutoLockController warns, resets on activity, respects busy/playback/off, and auto-locks', () {
      var now = 100000;
      var lockCount = 0;
      final autoLock = AutoLockController(
        onAutoLock: () async => lockCount++,
        nowMs: () => now,
      );
      addTearDown(autoLock.dispose);

      autoLock.configure(autoLockMinutes: 1, playbackKeepsUnlocked: false);
      autoLock.setUnlocked(true);

      // Entering warning phase, then activity resets the timer and clears warning.
      now += 40000;
      autoLock.tick();
      expect(autoLock.isWarning, isTrue);
      expect(lockCount, 0);

      autoLock.recordActivity();
      expect(autoLock.isWarning, isFalse);

      // Busy operations keep the vault awake even past the timeout.
      autoLock.setBusy(true);
      now += 120000;
      autoLock.tick();
      expect(lockCount, 0);
      autoLock.setBusy(false);

      // Playing video keeps awake ONLY when playbackKeepsUnlocked is true.
      autoLock.configure(autoLockMinutes: 1, playbackKeepsUnlocked: true);
      autoLock.setPlaying(true);
      now += 120000;
      autoLock.tick();
      expect(lockCount, 0);

      // Turning playbackKeepsUnlocked off allows auto-lock after timeout.
      autoLock.configure(autoLockMinutes: 1, playbackKeepsUnlocked: false);
      now += 120000;
      autoLock.tick();
      expect(lockCount, 1);

      // Auto-lock disabled (0 minutes) never locks.
      autoLock.configure(autoLockMinutes: 0, playbackKeepsUnlocked: false);
      autoLock.setUnlocked(true);
      now += 600000;
      autoLock.tick();
      expect(lockCount, 1);
    });

    test('AutoLockController hold defers an expired lock to the end of the operation', () {
      var now = 1000000;
      var lockCount = 0;
      final autoLock = AutoLockController(
        onAutoLock: () async => lockCount++,
        nowMs: () => now,
      );
      addTearDown(autoLock.dispose);
      autoLock.configure(autoLockMinutes: 1, playbackKeepsUnlocked: false);
      autoLock.setUnlocked(true);

      // A hold that ends before the timeout: nothing happens, and the
      // hold did not count as activity.
      autoLock.beginHold();
      now += 40000;
      autoLock.tick();
      expect(autoLock.isWarning, isTrue);
      autoLock.endHold();
      expect(lockCount, 0);
      expect(autoLock.lockOwed, isFalse);
      autoLock.recordActivity();

      // Nested holds (archive + disc): the timeout passes, the vault stays
      // open, and input afterwards does not cancel the owed lock.
      autoLock.beginHold();
      autoLock.beginHold();
      now += 120000;
      autoLock.tick();
      expect(lockCount, 0);
      expect(autoLock.lockOwed, isTrue);
      autoLock.recordActivity();
      autoLock.tick();
      expect(autoLock.lockOwed, isTrue);
      autoLock.endHold();
      expect(lockCount, 0, reason: 'one hold is still running');
      autoLock.endHold();
      expect(lockCount, 1);
      expect(autoLock.lockOwed, isFalse);

      // An extra endHold (e.g. after a manual lock) is harmless.
      autoLock.endHold();
      expect(autoLock.isHolding, isFalse);

      // A manual lock during a hold clears the owed lock: re-unlocking and
      // finishing the old operation must not lock again.
      autoLock.setUnlocked(true);
      autoLock.beginHold();
      now += 120000;
      autoLock.tick();
      expect(autoLock.lockOwed, isTrue);
      autoLock.setUnlocked(false);
      autoLock.setUnlocked(true);
      autoLock.endHold();
      expect(lockCount, 1);
    });

    test('PyxisAppController handles background/hidden events, fail-closed lock, and requirePassword', () async {
      final backend = FakePyxisBackend(
        platform: 'desktop',
        quickUnlockSupported: true,
      );
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      expect(app.screen, AppScreen.vault);

      // windowHidden with lockWhenHidden=false does NOT lock.
      backend.events.add(const PyxisEvent.windowHidden());
      await pumpEventQueue();
      expect(app.screen, AppScreen.vault);

      // lockedInBackground event forces immediate local lock.
      backend.events.add(const PyxisEvent.lockedInBackground());
      await pumpEventQueue();
      expect(app.screen, AppScreen.start);
      expect(app.statusBanner, contains('background'));

      // Fail-closed: even if backend.lock() throws, UI still locks locally.
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      backend.throwOnLock = true;
      await app.lockVault();
      expect(app.screen, AppScreen.start);
      expect(app.vaultInfo, isNull);
      expect(app.entryList, isNull);
      backend.throwOnLock = false;

      // requirePassword routes through quickLockRequirePassword when supported.
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      await app.lockVault(requirePassword: true);
      expect(app.screen, AppScreen.start);
      expect(backend.quickLockCalls, 1);
    });

    test('lock clears vault-derived error so decrypted filenames never leak to StartScreen', () async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      expect(app.screen, AppScreen.vault);

      // Simulate an in-vault error containing a decrypted filename (e.g. NameTaken).
      app.error = PyxisUiError(
        message: 'Name already exists: secret-passport-scan.pdf',
      );
      expect(app.error, isNotNull);

      await app.lockVault(reason: 'Vault locked.');
      expect(app.screen, AppScreen.start);
      expect(app.error, isNull);
      expect(app.statusBanner, 'Vault locked.');

      // Also verify background-lock event clears any active error.
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      app.error = PyxisUiError(
        message: 'Name already exists: confidential-tax-return.pdf',
      );
      backend.events.add(const PyxisEvent.lockedInBackground());
      await pumpEventQueue();
      expect(app.screen, AppScreen.start);
      expect(app.error, isNull);
      expect(app.statusBanner, contains('background'));
    });
  });

  test('a refresh that ends after Lock brings no names back', () async {
    final backend = FakePyxisBackend();
    final controller = PyxisAppController(backend);
    await controller.pickExistingVault();
    await controller.unlockWithPassword('correct-horse-battery');
    expect(controller.entryList, isNotNull);

    final answer = Completer<void>();
    backend.listAnswer = answer.future;
    final refresh = controller.refreshVault();
    await controller.lockVault();
    expect(controller.entryList, isNull);
    answer.complete();
    await refresh.then((_) {}, onError: (_) {});
    expect(controller.entryList, isNull);
    expect(controller.vaultInfo, isNull);

    controller.dispose();
    await backend.shutdown();
  });

  test('naturalCompare takes numbers of any length by their value', () {
    final names = ['a10', 'a9', 'a${'9' * 40}', 'a1${'0' * 40}', 'a009', 'a']
      ..sort(naturalCompare);
    expect(names, ['a', 'a9', 'a009', 'a10', 'a${'9' * 40}', 'a1${'0' * 40}']);
  });

  group('Slice 1 widget tests (Start, Unlock, CreateVault)', () {
    testWidgets('StartScreen shows desktop actions, remembered vault, and clears wrong password on UnlockScreen', (
      tester,
    ) async {
      final backend = FakePyxisBackend(
        lastVault: const FfiLastVault(path: '/home/user/Vault', name: 'Vault'),
      );
      final controller = PyxisAppController(backend);
      addTearDown(() async {
        controller.dispose();
        await backend.shutdown();
      });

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

      await tester.pumpAndSettle();
      expect(find.text('Add vault…'), findsOneWidget);
      expect(find.text('Vault'), findsOneWidget);
      await tester.tap(find.text('Vault'));
      await tester.pumpAndSettle();

      expect(find.text('Unlock vault'), findsOneWidget);

      // Wrong password shows error and clears the password field. Submitted
      // with Enter, as a keyboard-only user (and the F9 gate) does.
      await tester.enterText(find.byType(TextField), 'wrong-pass');
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pumpAndSettle();
      expect(find.text('Wrong password.'), findsOneWidget);
      final pwField = tester.widget<TextField>(find.byType(TextField));
      expect(pwField.controller?.text, isEmpty);
      // F9: the field gets its focus back, so a keyboard-only user can retry.
      expect(pwField.focusNode?.hasFocus, isTrue);

      // Correct password enters vault.
      await tester.enterText(find.byType(TextField), 'correct-horse-battery');
      await tester.tap(find.widgetWithText(FilledButton, 'Unlock'));
      await tester.pumpAndSettle();
      expect(find.text('UNLOCKED_VAULT'), findsOneWidget);
    });

    testWidgets('CreateVaultScreen validates password length and creates vault', (tester) async {
      final backend = FakePyxisBackend();
      final controller = PyxisAppController(backend);
      addTearDown(() async {
        controller.dispose();
        await backend.shutdown();
      });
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
      await tester.pumpAndSettle();
      final createBtn = find.widgetWithText(FilledButton, 'Create vault');
      await tester.ensureVisible(createBtn);
      await tester.pump();
      await tester.tap(createBtn);
      await tester.pump();
      expect(find.textContaining('at least 8 characters'), findsOneWidget);

      await tester.ensureVisible(fields.at(0));
      await tester.pump();
      await tester.enterText(fields.at(0), 'my-strong-passphrase');
      await tester.enterText(fields.at(1), 'my-strong-passphrase');
      await tester.pumpAndSettle();
      await tester.ensureVisible(createBtn);
      await tester.pump();
      await tester.tap(createBtn);
      await tester.pumpAndSettle();
      expect(find.text('CREATED_OK'), findsOneWidget);
      expect(backend.createdPages, (null, null), reason: 'the usual pages');
    });

    testWidgets('CreateVaultScreen offers smaller pages for many small files', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);
      final backend = FakePyxisBackend();
      final controller = PyxisAppController(backend);
      addTearDown(() async {
        controller.dispose();
        await backend.shutdown();
      });
      await controller.pickFolderForNewOrExisting();
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: CreateVaultScreen(controller: controller),
        ),
      );
      await tester.pumpAndSettle();

      final small = find.byKey(const Key('create-small-files'));
      final synced = find.byKey(const Key('create-synced'));
      // Vaults for a synced folder have their own page size.
      await tester.tap(synced);
      await tester.pumpAndSettle();
      expect(small, findsNothing);
      await tester.tap(synced);
      await tester.pumpAndSettle();
      await tester.tap(small);
      await tester.pumpAndSettle();

      final fields = find.byType(TextField);
      await tester.enterText(fields.at(0), 'my-strong-passphrase');
      await tester.enterText(fields.at(1), 'my-strong-passphrase');
      await tester.tap(find.widgetWithText(FilledButton, 'Create vault'));
      await tester.pumpAndSettle();
      expect(backend.createdPages, (256 * 1024, 256));
    });

    testWidgets('Android StartScreen opens vault from folder via pickVault and creates vault in external folder', (
      tester,
    ) async {
      final backend = FakePyxisBackend(platform: 'android');
      final controller = PyxisAppController(backend);
      addTearDown(() async {
        controller.dispose();
        await backend.shutdown();
      });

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
      expect(find.text('Open vault…'), findsOneWidget);
      await tester.tap(find.text('Open vault…'));
      await tester.pumpAndSettle();
      expect(find.text('Unlock vault'), findsOneWidget);

      // Go back and create a new vault using valid place + AES-256-GCM algorithm ID.
      await tester.tap(find.byTooltip('Back'));
      await tester.pumpAndSettle();

      await tester.tap(find.text('New vault…'));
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
      await tester.pumpAndSettle();
      final createBtn = find.widgetWithText(FilledButton, 'Create vault');
      await tester.ensureVisible(createBtn);
      await tester.pump();
      await tester.tap(createBtn);
      await tester.pumpAndSettle();
      expect(find.text('MOBILE_UNLOCKED'), findsOneWidget);
    });

    testWidgets('Android new-vault dialog outlives the start screen it was opened from', (
      tester,
    ) async {
      final backend = FakePyxisBackend(platform: 'android');
      await tester.pumpWidget(PyxisApp(backend: backend));
      await tester.pumpAndSettle();

      await tester.tap(find.text('New vault…'));
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField), 'PhoneVault');
      await tester.tap(find.text('Documents/Pyxis (default)'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Inside Pyxis (app storage)').last);
      await tester.pumpAndSettle();
      // The create screen replaces the start screen while the dialog still
      // fades out. Its text field must not use a disposed controller then.
      await tester.tap(find.text('Continue'));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.text('Create new vault'), findsOneWidget);
      expect(find.text('/data/vaults/PhoneVault'), findsOneWidget);
    });
  });
}
