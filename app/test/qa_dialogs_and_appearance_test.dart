import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/archive_dialogs.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/disc/disc_browser.dart';
import 'package:pyxis/features/diagnostics/diagnostics_screen.dart';
import 'package:pyxis/features/settings/appearance_screen.dart';
import 'package:pyxis/features/settings/recovery_dialogs.dart';

import 'fake_backend.dart';

Widget _wrapApp(PyxisAppController app, Widget child) {
  return ListenableBuilder(
    listenable: app,
    builder: (context, _) => MaterialApp(
      theme: buildPyxisTheme(
        brightness: Brightness.light,
        darkSurface: app.darkSurface,
        lightSurface: app.lightSurface,
        accent: app.accentPreset,
        customAccentHex: app.customAccentHex,
        density: app.uiDensity,
        reducedMotion: true,
      ),
      darkTheme: buildPyxisTheme(
        brightness: Brightness.dark,
        darkSurface: app.darkSurface,
        lightSurface: app.lightSurface,
        accent: app.accentPreset,
        customAccentHex: app.customAccentHex,
        density: app.uiDensity,
        reducedMotion: true,
      ),
      themeMode: app.flutterThemeMode,
      home: child,
    ),
  );
}

void main() {
  testWidgets(
    'AppearanceScreen flags #000000 on dark mode as Low contrast and auto-prefixes 6-char hex',
    (tester) async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() {
        app.dispose();
        return backend.shutdown();
      });
      app.setThemeMode(PyxisThemeMode.dark);
      app.setDarkSurface(PyxisDarkSurface.amoled);

      await tester.pumpWidget(_wrapApp(app, AppearanceScreen(app: app)));
      await tester.pumpAndSettle();

      // Light palette helper hint appears while in Dark mode.
      final lightHint = find.textContaining(
        'Applies when Pyxis is in Light mode',
      );
      await tester.scrollUntilVisible(
        lightHint,
        200,
        scrollable: find.byType(Scrollable).first,
      );
      expect(lightHint, findsOneWidget);

      final hexField = find.byType(TextField);
      await tester.scrollUntilVisible(
        hexField,
        200,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.enterText(hexField, '#000000');
      await tester.pump();

      // Limiting ratio against AMOLED #000000 bg is 1.0:1 (Low contrast), NOT 21.0:1 AAA.
      expect(find.textContaining('1.0:1 (Low contrast)'), findsOneWidget);
      expect(find.textContaining('21.0:1 (AAA)'), findsNothing);

      // Pasting 6 hex digits without '#' succeeds on Apply.
      await tester.enterText(hexField, '60a5fa');
      await tester.pump();
      await tester.tap(find.widgetWithText(FilledButton, 'Apply'));
      await tester.pumpAndSettle();
      expect(app.customAccentHex, '#60A5FA');
    },
  );

  testWidgets(
    'DiscBrowser preserves selection when Extract dialog is closed, supports Select all/Clear, and fits 412px mobile',
    (tester) async {
      final iso = FfiEntryInfo(
        id: 'cccccccccccccccccccccccccccccccc',
        name: 'Backups/Holiday.iso',
        size: BigInt.from(1024),
        kind: 'disc',
        tags: const [],
      );
      final backend = FakePyxisBackend(initialEntries: [iso]);
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      addTearDown(() {
        browser.dispose();
        app.dispose();
        return backend.shutdown();
      });

      tester.view.physicalSize = const Size(412, 915);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        _wrapApp(app, DiscBrowserScreen(app: app, browser: browser, entry: iso)),
      );
      await tester.pumpAndSettle();

      // Compact mobile label keeps the title from being crushed.
      expect(find.text('Extract…'), findsOneWidget);
      expect(find.text('HOLIDAY_2026'), findsOneWidget);

      // Select all, open Extract dialog, click Close -> selection MUST persist.
      await tester.tap(find.byKey(const Key('disc-select-all')));
      await tester.pump();
      expect(find.byKey(const Key('disc-clear-selection')), findsOneWidget);

      await tester.tap(find.byKey(const Key('disc-extract')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();

      // Selection was NOT wiped by cancelling the dialog.
      expect(find.byKey(const Key('disc-clear-selection')), findsOneWidget);

      // Clear selection resets back to empty.
      await tester.tap(find.byKey(const Key('disc-clear-selection')));
      await tester.pump();
      expect(find.byKey(const Key('disc-clear-selection')), findsNothing);
    },
  );

  testWidgets(
    'Archive Extract dialog targets archive parent folder and displays explicit destination',
    (tester) async {
      final archive = FfiEntryInfo(
        id: 'dddddddddddddddddddddddddddddddd',
        name: 'Archives/bundle.zip',
        size: BigInt.from(512),
        kind: 'archive',
        tags: const [],
      );
      final backend = FakePyxisBackend(initialEntries: [archive]);
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      addTearDown(() {
        browser.dispose();
        app.dispose();
        return backend.shutdown();
      });
      // Navigate browser elsewhere to verify extraction uses archive's parent folder.
      browser.navigateTo('OtherFolder');

      await tester.pumpWidget(
        _wrapApp(
          app,
          Builder(
            builder: (ctx) => TextButton(
              onPressed: () =>
                  unawaited(showExtractDialog(ctx, browser, archive)),
              child: const Text('Open'),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Open'));
      await tester.pumpAndSettle();

      expect(find.text('Extracting into "Archives/".'), findsOneWidget);
      await tester.tap(find.widgetWithText(FilledButton, 'Extract'));
      await tester.pumpAndSettle();
      expect(backend.lastExtractRequest?.destFolder, 'Archives');
    },
  );

  testWidgets(
    'Recovery key reveal holds auto-lock until dismissed and unlock cancel clears error',
    (tester) async {
      var now = 100000;
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend, nowMs: () => now);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      app.autoLock.configure(autoLockMinutes: 1, playbackKeepsUnlocked: false);
      addTearDown(() {
        app.dispose();
        return backend.shutdown();
      });

      await tester.pumpWidget(
        _wrapApp(
          app,
          Builder(
            builder: (ctx) => Column(
              children: [
                TextButton(
                  onPressed: () => unawaited(
                    showRecoveryKeyRevealDialog(
                      ctx,
                      app: app,
                      recoveryKey:
                          'PYXIS-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-JJJJ-KKKK-MMMM-NNNN-PPPP-QQQQ',
                    ),
                  ),
                  child: const Text('Reveal'),
                ),
                TextButton(
                  onPressed: () =>
                      unawaited(showRecoveryKeyUnlockDialog(ctx, app: app)),
                  child: const Text('UnlockRec'),
                ),
              ],
            ),
          ),
        ),
      );

      await tester.tap(find.text('Reveal'));
      await tester.pumpAndSettle();

      // Advance well past auto-lock timeout while reveal dialog is open: must stay unlocked.
      now += 120000;
      app.autoLock.tick();
      expect(app.screen, AppScreen.vault);

      await tester.tap(find.byType(CheckboxListTile));
      await tester.pump();
      await tester.tap(find.widgetWithText(FilledButton, 'Done'));
      await tester.pumpAndSettle();

      // Cancel Recovery Key unlock dialog clears stale app.error.
      app.setError(
        const FfiError(
          code: 'invalid-recovery-key',
          message: 'Bad recovery key.',
          hint: '',
          detail: '',
        ),
      );
      await tester.tap(find.text('UnlockRec'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(app.error, isNull);
    },
  );

  testWidgets('DiagnosticsScreen persists log history and supports copy/clear', (
    tester,
  ) async {
    final backend = FakePyxisBackend();
    final app = PyxisAppController(backend);
    addTearDown(() {
      app.dispose();
      return backend.shutdown();
    });

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(SystemChannels.platform, (call) async {
          if (call.method == 'Clipboard.setData') return null;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(SystemChannels.platform, null),
    );

    await tester.pumpWidget(_wrapApp(app, DiagnosticsScreen(app: app)));
    await tester.pumpAndSettle();

    expect(find.byTooltip('Copy log'), findsOneWidget);
    expect(find.byTooltip('Clear log'), findsOneWidget);
    expect(find.text('12ms'), findsOneWidget);

    await tester.tap(find.byTooltip('Copy log'));
    await tester.pump();
    expect(find.text('Diagnostics log copied to clipboard.'), findsOneWidget);

    await tester.tap(find.byTooltip('Clear log'));
    await tester.pump();
    expect(find.text('No lifecycle events recorded yet.'), findsOneWidget);
  });
}
