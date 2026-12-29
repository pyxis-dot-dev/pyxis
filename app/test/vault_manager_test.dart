import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/settings/settings_screen.dart';
import 'package:pyxis/main.dart';

import 'fake_backend.dart';

const _listPassword = 'list-test-pass';

FfiVaultItem _vault(
  String name, {
  String? label,
  bool missing = false,
  bool synced = false,
}) => FakePyxisBackend.vaultItem(
  '/home/user/$name',
  name: label,
  place: 'Home',
  missing: missing,
  synced: synced,
);

/// Vaults to look at again after what a test did.
class _SlowBackend extends FakePyxisBackend {
  Completer<void>? holdList;

  @override
  Future<FfiVaultList> listVaults() async {
    final list = await super.listVaults();
    await holdList?.future;
    return list;
  }
}

void main() {
  late int now;

  Future<void> start(WidgetTester tester, FakePyxisBackend backend) async {
    now = 1000000;
    tester.view.physicalSize = const Size(1000, 2400);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(PyxisApp(backend: backend, nowMs: () => now));
    await tester.pumpAndSettle();
  }

  Future<void> tap(WidgetTester tester, Finder what) async {
    await tester.ensureVisible(what);
    await tester.tap(what);
    await tester.pumpAndSettle();
  }

  Future<void> act(WidgetTester tester, String name, String action) async {
    await tap(tester, find.byKey(Key('vault-actions-/home/user/$name')));
    await tap(tester, find.text(action));
  }

  FakePyxisBackend withVaults(List<FfiVaultItem> vaults) =>
      FakePyxisBackend()..vaults = vaults;

  FakePyxisBackend withPassword({bool locked = true}) =>
      withVaults([_vault('Photos'), _vault('Papers')])
        ..listPassword = _listPassword
        ..listLocked = locked;

  Finder button(String text) => find.widgetWithText(FilledButton, text);

  group('the list', () {
    testWidgets('without one, a vault is opened or made', (tester) async {
      final backend = FakePyxisBackend();
      await start(tester, backend);
      expect(find.text('New vault…'), findsOneWidget);
      expect(find.byKey(const Key('add-vault')), findsNothing);
      await tap(tester, find.text('Open vault…'));
      expect(find.text('Unlock vault'), findsOneWidget);
    });

    testWidgets('a vault is added without being opened', (tester) async {
      final backend = withVaults([_vault('Photos')]);
      await start(tester, backend);
      await tap(tester, find.byKey(const Key('add-vault')));
      expect(find.text('Vault on a server…'), findsNothing);
      await tap(tester, find.text('Existing vault…'));
      expect(find.text('Picked'), findsOneWidget);
      expect(find.text('Photos'), findsOneWidget);
      expect(backend.selectedPath, isNull);
    });

    testWidgets('a vault is opened by keyboard alone', (tester) async {
      final backend = withVaults([_vault('Photos'), _vault('Papers')]);
      await start(tester, backend);
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pumpAndSettle();
      expect(backend.selectedPath, '/home/user/Photos');
      expect(find.text('Unlock vault'), findsOneWidget);
    });

    testWidgets('a vault gets another name, on the list only', (tester) async {
      final backend = withVaults([_vault('Photos')]);
      await start(tester, backend);
      await act(tester, 'Photos', 'Rename…');
      await tester.enterText(find.byType(TextField), 'Family');
      await tap(tester, button('Rename'));
      expect(find.text('Family'), findsOneWidget);
      expect(find.textContaining('Folder "Photos"'), findsOneWidget);
      await act(tester, 'Photos', 'Rename…');
      await tester.enterText(find.byType(TextField), '');
      await tap(tester, button('Rename'));
      expect(find.text('Photos'), findsOneWidget);
    });

    testWidgets('the menu also opens with the right mouse button', (
      tester,
    ) async {
      final backend = withVaults([_vault('Photos')]);
      await start(tester, backend);
      await tester.tap(find.text('Photos'), buttons: kSecondaryButton);
      await tester.pumpAndSettle();
      await tap(tester, find.text('Pin to the top'));
      expect(backend.vaults.single.pinned, isTrue);
      expect(find.byIcon(Icons.push_pin_outlined), findsOneWidget);
      expect(backend.selectedPath, isNull);
    });

    testWidgets('removing a vault from the list deletes nothing', (
      tester,
    ) async {
      final backend = withVaults([_vault('Photos'), _vault('Papers')]);
      await start(tester, backend);
      await act(tester, 'Photos', 'Remove from the list…');
      expect(find.textContaining('stays where it is'), findsOneWidget);
      await tap(tester, find.text('Cancel'));
      expect(find.text('Photos'), findsOneWidget);
      await act(tester, 'Photos', 'Remove from the list…');
      await tap(tester, button('Remove'));
      expect(find.text('Photos'), findsNothing);
      expect(find.text('Papers'), findsOneWidget);
      expect(backend.deleted, isEmpty);
    });

    testWidgets('a vault is deleted only if its folder was named', (
      tester,
    ) async {
      final backend = withVaults([
        _vault('Photos', label: 'Family', synced: true),
      ])..deletedFolderGone = false;
      await start(tester, backend);
      await act(tester, 'Photos', 'Delete vault…');
      expect(find.textContaining('your other devices too'), findsOneWidget);
      final delete = button('Delete vault');
      for (final typed in ['', 'Family', 'photos']) {
        await tester.enterText(find.byType(TextField), typed);
        await tester.testTextInput.receiveAction(TextInputAction.done);
        await tester.pumpAndSettle();
        expect(tester.widget<FilledButton>(delete).onPressed, isNull);
      }
      expect(backend.deleted, isEmpty);
      await tester.enterText(find.byType(TextField), 'Photos');
      await tester.pumpAndSettle();
      await tap(tester, delete);
      expect(backend.deleted, ['/home/user/Photos']);
      expect(find.text('Family'), findsNothing);
      expect(find.textContaining('was kept'), findsOneWidget);
    });

    testWidgets('a missing vault can be found, but not deleted or moved', (
      tester,
    ) async {
      final backend = withVaults([_vault('Photos', missing: true)])
        ..nextPickedVault = '/mnt/new/Photos';
      await start(tester, backend);
      expect(find.textContaining('Not found'), findsOneWidget);
      await tap(tester, find.byTooltip('More actions'));
      expect(find.text('Delete vault…'), findsNothing);
      expect(find.text('Move…'), findsNothing);
      await tap(tester, find.text('Find it…'));
      expect(find.textContaining('Not found'), findsNothing);
      expect(backend.vaults.single.id, '/mnt/new/Photos');
    });

    testWidgets('many vaults can be searched', (tester) async {
      final backend = withVaults([
        for (final name in ['One', 'Two', 'Three', 'Four']) _vault(name),
        _vault('Five', label: 'Holidays'),
      ]);
      await start(tester, backend);
      final search = find.byKey(const Key('search-vaults'));
      await tester.enterText(search, 'holi');
      await tester.pumpAndSettle();
      expect(find.text('Holidays'), findsOneWidget);
      expect(find.text('One'), findsNothing);
      await tester.enterText(search, 'nothing like it');
      await tester.pumpAndSettle();
      expect(find.text('No vault found.'), findsOneWidget);
    });

    testWidgets('an error is shown, and the list looked at again', (
      tester,
    ) async {
      final backend = withVaults([_vault('Photos')])
        ..deleteVaultError = const FfiError(
          code: 'busy',
          message: 'Another program uses this vault.',
          hint: '',
          detail: '',
        );
      await start(tester, backend);
      final before = backend.listLookups;
      await act(tester, 'Photos', 'Delete vault…');
      await tester.enterText(find.byType(TextField), 'Photos');
      await tester.pumpAndSettle();
      await tap(tester, button('Delete vault'));
      expect(find.text('Another program uses this vault.'), findsOneWidget);
      expect(find.text('Photos'), findsOneWidget);
      expect(backend.listLookups, greaterThan(before));
    });

    testWidgets('folders dropped on the window are added', (tester) async {
      final backend = withVaults([_vault('Photos')]);
      final app = PyxisAppController(backend);
      addTearDown(app.dispose);
      await tester.pump();
      app.onDesktopDropHover();
      expect(app.dropAccepted, isTrue);
      app.onDesktopDrop(['/a/One', '/a/Two']);
      await tester.pumpAndSettle();
      expect(
        app.vaultList.vaults.map((v) => v.name),
        containsAll(['One', 'Two', 'Photos']),
      );
      expect(app.screen, AppScreen.start);
      app.onDesktopDrop(['/a/note.txt']);
      await tester.pumpAndSettle();
      expect(app.error?.code, 'not-a-vault');

      // With the list locked there is nothing to add it to.
      backend.listPassword = _listPassword;
      await app.lockList();
      app.onDesktopDrop(['/a/One', '/a/Two']);
      await tester.pumpAndSettle();
      expect(app.screen, AppScreen.start);
      expect(app.error, isNotNull);
      app.onDesktopDrop(['/a/Three']);
      await tester.pumpAndSettle();
      expect(app.screen, AppScreen.unlock);
      expect(backend.selectedPath, '/a/Three');
    });
  });

  group('the locked list', () {
    testWidgets('shows no vault until its password is typed', (tester) async {
      await start(tester, withPassword());
      expect(find.text('Photos'), findsNothing);
      // A vault can be opened all the same.
      expect(find.text('Open vault…'), findsOneWidget);
      final field = find.byKey(const Key('list-password'));
      await tester.enterText(field, 'Another password');
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pumpAndSettle();
      expect(find.textContaining('Wrong password'), findsOneWidget);
      final typed = tester.widget<TextField>(field);
      expect(typed.controller!.text, isEmpty);
      expect(typed.focusNode!.hasFocus, isTrue);
      await tester.enterText(field, _listPassword);
      await tap(tester, find.text('Unlock list'));
      expect(find.text('Photos'), findsOneWidget);
      await tap(tester, find.byTooltip('Lock the list of vaults'));
      expect(find.text('Photos'), findsNothing);
      expect(field, findsOneWidget);
    });

    testWidgets('a forgotten password costs only the list', (tester) async {
      final backend = withPassword();
      await start(tester, backend);
      await tap(tester, find.text('Forgot it?'));
      expect(find.textContaining('stay where they are'), findsOneWidget);
      await tap(tester, button('Reset list'));
      expect(backend.listPassword, isNull);
      expect(backend.deleted, isEmpty);
      expect(find.byKey(const Key('locked-list')), findsNothing);
      expect(find.text('Open vault…'), findsOneWidget);
    });

    testWidgets('it is locked after inactivity, with what lies over it', (
      tester,
    ) async {
      final backend = withPassword(locked: false);
      await start(tester, backend);
      await act(tester, 'Photos', 'Rename…');
      expect(find.byType(AlertDialog), findsOneWidget);
      // Typing counts as activity.
      now += 14 * 60000;
      await tester.sendKeyEvent(LogicalKeyboardKey.keyA);
      now += 14 * 60000;
      await tester.pump(const Duration(seconds: 1));
      expect(find.byType(AlertDialog), findsOneWidget);
      now += 2 * 60000;
      await tester.pump(const Duration(seconds: 1));
      await tester.pumpAndSettle();
      expect(backend.listLocked, isTrue);
      expect(find.byType(AlertDialog), findsNothing);
      expect(find.byKey(const Key('locked-list')), findsOneWidget);
    });

    testWidgets('inactivity locks the vault and the list', (tester) async {
      final backend = withPassword(locked: false);
      await start(tester, backend);
      await tap(tester, find.text('Photos'));
      await tester.enterText(find.byType(TextField), backend.password!);
      await tap(tester, button('Unlock'));
      now += 16 * 60000;
      await tester.pump(const Duration(seconds: 1));
      await tester.pumpAndSettle();
      expect(backend.lockCalls, 1);
      expect(backend.listLocked, isTrue);
      expect(find.byKey(const Key('locked-list')), findsOneWidget);
      expect(find.text('Photos'), findsNothing);
    });

    testWidgets('a slow answer does not bring it back', (tester) async {
      final backend = _SlowBackend()
        ..vaults = [_vault('Photos')]
        ..listPassword = _listPassword;
      final app = PyxisAppController(backend);
      addTearDown(app.dispose);
      await tester.pump();
      expect(app.vaultList.vaults, hasLength(1));
      final hold = backend.holdList = Completer();
      final slow = app.refreshVaults();
      await tester.pump();
      backend.holdList = null;
      await app.lockList();
      hold.complete();
      await slow;
      expect(app.listIsLocked, isTrue);
      expect(app.vaultList.vaults, isEmpty);
    });

    testWidgets('a fingerprint opens it on a phone', (tester) async {
      final backend =
          FakePyxisBackend(platform: 'android', quickUnlockSupported: true)
            ..vaults = [_vault('Photos')]
            ..listPassword = _listPassword
            ..listLocked = true
            ..fakeListQuickStatus = const FfiQuickStatus(
              enabled: true,
              allowed: true,
              autoPrompt: true,
              message: '',
            );
      await start(tester, backend);
      await tap(tester, find.text('Unlock list with fingerprint'));
      expect(find.text('Photos'), findsOneWidget);
    });
  });

  group('settings', () {
    Future<void> open(WidgetTester tester, FakePyxisBackend backend) async {
      await start(tester, backend);
      await tap(tester, find.byTooltip('Settings & About'));
      expect(find.byType(SettingsScreen), findsOneWidget);
    }

    Finder entry(String title) => find.descendant(
      of: find.widgetWithText(ListTile, title),
      matching: find.byType(OutlinedButton),
    );

    testWidgets('give the list a password, and take it off', (tester) async {
      final backend = withVaults([_vault('Photos')]);
      await open(tester, backend);
      await tap(tester, entry('Password for the list of vaults'));
      final fields = find.descendant(
        of: find.byType(AlertDialog),
        matching: find.byType(TextField),
      );
      await tester.enterText(fields.at(0), 'short');
      await tap(tester, button('Set password'));
      expect(find.textContaining('at least 8'), findsOneWidget);
      await tester.enterText(fields.at(0), _listPassword);
      await tester.enterText(fields.at(1), 'something else');
      await tap(tester, button('Set password'));
      expect(find.textContaining('do not match'), findsOneWidget);
      expect(backend.listPassword, isNull);
      await tester.enterText(fields.at(1), _listPassword);
      await tap(tester, button('Set password'));
      expect(backend.listPassword, _listPassword);

      await tap(tester, find.text('Lock the list together with a vault'));
      expect(backend.lockListWithVault, isTrue);
      await tap(tester, entry('Take the password off'));
      expect(backend.listPassword, isNull);
    });

    testWidgets('say so when the list is locked', (tester) async {
      await open(tester, withPassword());
      expect(find.text('The list of vaults is locked'), findsOneWidget);
      expect(find.text('Clear the list'), findsNothing);
      final remember = find.widgetWithText(
        SwitchListTile,
        'Remember the vaults you open',
      );
      expect(tester.widget<SwitchListTile>(remember).onChanged, isNull);
    });

    testWidgets('clear the list only after a question', (tester) async {
      final backend = withVaults([_vault('Photos')]);
      await open(tester, backend);
      await tap(tester, find.text('Remember the vaults you open'));
      await tap(tester, find.text('Cancel'));
      expect(backend.getSettings().rememberLastVault, isTrue);
      await tap(tester, entry('Clear the list'));
      await tap(tester, button('Clear list'));
      expect(backend.vaults, isEmpty);
    });
  });

  testWidgets('with a vault open, coming back looks at no other vault', (
    tester,
  ) async {
    final backend = FakePyxisBackend();
    final app = PyxisAppController(backend, nowMs: () => 0);
    addTearDown(app.dispose);
    await app.onAppResumed();
    final onStart = backend.listLookups;
    expect(onStart, greaterThan(1));

    app.screen = AppScreen.vault;
    await app.onAppResumed();
    expect(backend.listLookups, onStart);
  });
}
