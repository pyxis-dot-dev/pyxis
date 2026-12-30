import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/features/container/container_screen.dart';

import 'fake_backend.dart';

void main() {
  Future<(FakePyxisBackend, PyxisAppController)> unlocked(
    WidgetTester tester,
  ) async {
    tester.view.physicalSize = const Size(1280, 3000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final backend = FakePyxisBackend();
    final app = PyxisAppController(backend);
    addTearDown(() async {
      app.dispose();
      await backend.shutdown();
    });
    await app.pickExistingVault();
    expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
    return (backend, app);
  }

  testWidgets('repair data is turned on and off', (tester) async {
    final (backend, app) = await unlocked(tester);
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPyxisTheme(),
        home: ContainerScreen(app: app),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('unprotect-vault')), findsNothing);

    await tester.tap(find.byKey(const Key('protect-vault')));
    await tester.pumpAndSettle();
    expect(backend.protection.isOn, isTrue);
    expect(find.text('The vault is protected now.'), findsOneWidget);
    expect(find.textContaining('It is up to date.'), findsOneWidget);
    expect(find.text('Check and repair'), findsOneWidget);

    await tester.tap(find.byKey(const Key('unprotect-vault')));
    await tester.pumpAndSettle();
    expect(backend.protection.isOn, isFalse);
    expect(find.text('Protect this vault'), findsOneWidget);
  });

  testWidgets('the user hears of repaired damage once', (tester) async {
    final (backend, app) = await unlocked(tester);
    final browser = BrowserController(app);
    addTearDown(browser.dispose);
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPyxisTheme(),
        home: ListenableBuilder(
          listenable: app,
          builder: (_, _) => VaultShell(app: app, browser: browser),
        ),
      ),
    );
    await tester.pumpAndSettle();
    const banner = Key('vault-repaired-banner');
    expect(find.byKey(banner), findsNothing);
    backend.events.add(
      PyxisEvent.vaultRepaired(pages: BigInt.from(3), lost: BigInt.zero),
    );
    await tester.pumpAndSettle();
    expect(find.textContaining('3 pages repaired.'), findsOneWidget);
    await tester.tap(find.byKey(const Key('vault-repaired-dismiss')));
    await tester.pumpAndSettle();
    expect(find.byKey(banner), findsNothing);
  });
}
