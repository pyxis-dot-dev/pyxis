import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/browser_dialogs.dart';
import 'package:pyxis/features/browser/trash_screen.dart';
import 'package:pyxis/features/browser/vault_shell.dart';

import 'fake_backend.dart';

FfiEntryInfo _file(String name) => FfiEntryInfo(
  id: name,
  name: name,
  size: BigInt.from(1000),
  kind: 'text',
  tags: const [],
);

Future<(FakePyxisBackend, PyxisAppController, BrowserController)> _open() async {
  final backend = FakePyxisBackend(
    initialEntries: [_file('a.txt'), _file('b.txt'), _file('c.txt')],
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
  return (backend, app, browser);
}

Widget _page(Widget home) =>
    MaterialApp(theme: buildPyxisTheme(), home: home);

FfiAddResult _needsToGrow() => FfiAddResult(
  added: BigInt.zero,
  errors: const [],
  cancelled: false,
  pendingGrow: FfiGrowPendingView(
    token: 't',
    currentPages: 1,
    proposedPages: 2,
    currentBytes: BigInt.from(1024),
    proposedBytes: BigInt.from(2048),
    extraBytes: BigInt.from(1024),
  ),
  problems: const [],
  needsGrowth: true,
);

void main() {
  testWidgets('Delete moves to the trash, Shift+Delete asks and deletes', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1400, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final (backend, app, browser) = await _open();
    await tester.pumpWidget(
      _page(
        ListenableBuilder(
          listenable: Listenable.merge([app, browser]),
          builder: (_, _) => VaultShell(app: app, browser: browser),
        ),
      ),
    );
    await tester.pumpAndSettle();

    browser.selectOnly('e:a.txt');
    await tester.sendKeyEvent(LogicalKeyboardKey.delete);
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(browser.toast, 'Moved 1 file to the trash.');
    expect(browser.toastUndoable, isTrue);
    expect(browser.lastUndo!.single.name, 'a.txt');
    expect(backend.trash.values.single.single.id, 'a.txt');

    browser.selectOnly('e:b.txt');
    await tester.sendKeyDownEvent(LogicalKeyboardKey.shiftLeft);
    await tester.sendKeyEvent(LogicalKeyboardKey.delete);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.shiftLeft);
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Delete'));
    await tester.pumpAndSettle();
    expect(browser.toast, 'Deleted 1 file.');
    expect(browser.lastUndo, isNull);
    expect(backend.trash, hasLength(1));
    expect(backend.entries.map((e) => e.id), ['c.txt']);
  });

  testWidgets('without the trash, Delete asks first', (tester) async {
    final (backend, app, browser) = await _open();
    await app.saveSettings(
      const FfiSettingsInput(
        autoLockMinutes: 15,
        lockWhenHidden: false,
        playbackKeepsUnlocked: true,
        rememberLastVault: true,
        deleteForGood: true,
      ),
    );
    late BuildContext context;
    await tester.pumpWidget(
      _page(Builder(builder: (c) => Text('${(context = c).mounted}'))),
    );
    browser.selectOnly('e:a.txt');
    final deleted = deleteSelection(context, browser);
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Delete'));
    await tester.pumpAndSettle();
    await deleted;
    expect(backend.trash, isEmpty);
    expect(backend.entries, hasLength(2));
  });

  testWidgets('files come back from the trash, or are gone for good', (
    tester,
  ) async {
    final (backend, app, browser) = await _open();
    browser.selectOnly('e:a.txt');
    await browser.deleteSelected(forGood: false);
    browser
      ..selectOnly('e:b.txt')
      ..toggleSelect('e:c.txt');
    await browser.deleteSelected(forGood: false);
    await tester.pumpWidget(_page(TrashScreen(browser: browser)));
    await tester.pumpAndSettle();
    expect(find.textContaining('Deleted 20'), findsNWidgets(2));

    await tester.tap(find.text('Restore all 2'));
    await tester.pumpAndSettle();
    expect(find.text('b.txt'), findsNothing);
    expect(app.entryList!.entries, hasLength(2));

    await tester.tap(find.byTooltip('Delete for good'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Delete for good'));
    await tester.pumpAndSettle();
    expect(find.text('The trash is empty.'), findsOneWidget);
    expect(find.byKey(const Key('empty-trash')), findsNothing);
    expect(backend.entries, hasLength(2));
  });

  testWidgets('a full vault offers to empty the trash before it grows', (
    tester,
  ) async {
    final (backend, app, browser) = await _open();
    late BuildContext context;
    await tester.pumpWidget(
      _page(Builder(builder: (c) => Text('${(context = c).mounted}'))),
    );
    var done = handlePendingImportResult(context, browser, _needsToGrow());
    await tester.pumpAndSettle();
    expect(find.text('Empty trash & import'), findsNothing);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    await done;

    browser.selectOnly('e:a.txt');
    await browser.deleteSelected(forGood: false);
    done = handlePendingImportResult(context, browser, _needsToGrow());
    await tester.pumpAndSettle();
    expect(find.textContaining('The trash holds 1000 B'), findsOneWidget);
    await tester.tap(find.text('Empty trash & import'));
    await tester.pumpAndSettle();
    await done;
    expect(backend.emptiedForImport, 1);
    expect(backend.trash, isEmpty);
  });
}
