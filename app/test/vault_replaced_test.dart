import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_shell.dart';

import 'fake_backend.dart';

const _banner = Key('vault-replaced-banner');
const _keep = Key('vault-replaced-keep');
const _elsewhere = Key('vault-replaced-keep-elsewhere');
const _lock = Key('vault-replaced-lock');

void main() {
  Future<(FakePyxisBackend, PyxisAppController)> openShell(
    WidgetTester tester, {
    String platform = 'desktop',
  }) async {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final backend = FakePyxisBackend(platform: platform);
    final app = PyxisAppController(backend);
    final browser = BrowserController(app);
    addTearDown(() async {
      browser.dispose();
      app.dispose();
      await backend.shutdown();
    });
    await app.pickExistingVault();
    expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPyxisTheme(),
        // As in main.dart, which rebuilds the shell with the controller.
        home: ListenableBuilder(
          listenable: app,
          builder: (_, _) => VaultShell(app: app, browser: browser),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byKey(_banner), findsNothing);
    backend.events.add(const PyxisEvent.vaultFileReplaced());
    await tester.pumpAndSettle();
    expect(find.byKey(_banner), findsOneWidget);
    return (backend, app);
  }

  testWidgets('a replaced vault can be kept as a copy, then locked', (
    tester,
  ) async {
    final (backend, app) = await openShell(tester);
    await tester.tap(find.byKey(_keep));
    await tester.pumpAndSettle();
    expect(backend.saveOpenVersionCalls, [false]);
    expect(find.textContaining('/tmp/Test Vault (my version)'), findsOneWidget);
    expect(find.byKey(_keep), findsNothing);
    expect(app.busy, isFalse);

    await tester.tap(find.byKey(_lock));
    await tester.pumpAndSettle();
    expect(app.screen, AppScreen.start);
    expect(app.vaultReplaced, isFalse);
    expect(app.keptVersionPath, isNull);
  });

  testWidgets('a failed copy keeps the offer and says why', (tester) async {
    final (backend, app) = await openShell(tester);
    backend.saveOpenVersionOverride = () async => throw const FfiError(
      code: 'disk-full',
      message: 'The disk is full.',
      hint: '',
      detail: '',
    );
    await tester.tap(find.byKey(_keep));
    await tester.pumpAndSettle();
    expect(find.text('The disk is full.'), findsOneWidget);
    expect(find.byKey(_keep), findsOneWidget);

    // Somewhere else, first cancelled in the folder picker.
    backend.saveOpenVersionOverride = () async => null;
    await tester.tap(find.byKey(_elsewhere));
    await tester.pumpAndSettle();
    expect(backend.saveOpenVersionCalls, [false, true]);
    expect(app.error, isNull);
    expect(find.byKey(_keep), findsOneWidget);
  });

  testWidgets('a late notice does not reach the next vault', (tester) async {
    final (backend, app) = await openShell(tester);
    await app.lockVault();
    backend.events.add(const PyxisEvent.vaultFileReplaced());
    await tester.pumpAndSettle();
    expect(app.vaultReplaced, isFalse);
  });

  testWidgets('without a folder picker there is one place to keep it', (
    tester,
  ) async {
    await openShell(tester, platform: 'android');
    expect(find.byKey(_keep), findsOneWidget);
    expect(find.byKey(_elsewhere), findsNothing);
  });
}
