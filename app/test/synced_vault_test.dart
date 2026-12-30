import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/auth_screens.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/features/container/container_screen.dart';
import 'package:pyxis/features/container/merge_screen.dart';
import 'package:pyxis/features/container/synced_vault.dart';
import 'package:pyxis/features/settings/settings_screen.dart';
import 'package:pyxis/platform/pyxis_loader.dart';
import 'package:pyxis/platform/pyxis_os.dart';

import 'fake_backend.dart';
import 'ffi_test_helper.dart';

FfiSyncStatus _status({
  int unread = 0,
  int others = 0,
  List<String> missing = const [],
  List<String> bothKept = const [],
}) => FfiSyncStatus(
  unread: BigInt.from(unread),
  others: BigInt.from(others),
  missing: missing,
  bothKept: bothKept,
);

const _password = 'correct-horse-battery';

const _otherDevice = FfiMergeCopy(
  path: '/v/roots/00ff.pxr',
  name: '',
  isFolder: false,
  isOtherDevice: true,
  needsPassword: false,
  needsKeyfile: false,
);

void main() {
  tearDown(() => debugOverridePyxisOs = null);

  Future<(FakePyxisBackend, PyxisAppController)> start(
    WidgetTester tester, {
    String platform = 'desktop',
  }) async {
    tester.view.physicalSize = const Size(1000, 3000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final backend = FakePyxisBackend(platform: platform);
    final app = PyxisAppController(backend);
    addTearDown(() async {
      app.dispose();
      await backend.shutdown();
    });
    return (backend, app);
  }

  Future<(FakePyxisBackend, PyxisAppController)> unlocked(
    WidgetTester tester, {
    String platform = 'desktop',
    FfiSyncStatus? sync,
  }) async {
    final (backend, app) = await start(tester, platform: platform);
    backend.fakeSync = sync;
    await app.pickExistingVault();
    expect(await app.unlockWithPassword(_password), isTrue);
    return (backend, app);
  }

  Future<void> show(WidgetTester tester, Widget screen) async {
    await tester.pumpWidget(const SizedBox());
    await tester.pumpWidget(
      MaterialApp(theme: buildPyxisTheme(), home: screen),
    );
    await tester.pumpAndSettle();
  }

  Future<void> tap(WidgetTester tester, Finder finder) async {
    await tester.ensureVisible(finder);
    await tester.tap(finder);
    await tester.pumpAndSettle();
  }

  group('a new vault', () {
    Future<void> create(WidgetTester tester) async {
      await tester.enterText(find.byType(TextField).at(0), _password);
      await tester.enterText(find.byType(TextField).at(1), _password);
      await tap(tester, find.widgetWithText(FilledButton, 'Create vault'));
    }

    testWidgets('is an ordinary one unless asked for', (tester) async {
      final (backend, app) = await start(tester);
      await app.pickFolderForNewOrExisting();
      await show(tester, CreateVaultScreen(controller: app));
      expect(find.byKey(const Key('hide-used')), findsNothing);
      expect(find.byKey(const Key('large-vault')), findsNothing);
      await create(tester);
      expect(backend.createSyncedCalls, isEmpty);
      expect(app.vaultInfo, isNotNull);
    });

    testWidgets('for a synced folder hides how full it is', (tester) async {
      for (final hide in [true, false]) {
        final (backend, app) = await start(tester);
        await app.pickFolderForNewOrExisting();
        await show(tester, CreateVaultScreen(controller: app));
        await tap(tester, find.byKey(const Key('create-synced')));
        if (!hide) await tap(tester, find.byKey(const Key('hide-used')));
        await create(tester);
        expect(backend.createSyncedCalls, [(hide, false)]);
      }
    });

    testWidgets('for a synced folder can be made for 4 TiB', (tester) async {
      final (backend, app) = await start(tester);
      await app.pickFolderForNewOrExisting();
      await show(tester, CreateVaultScreen(controller: app));
      await tap(tester, find.byKey(const Key('create-synced')));
      await tap(tester, find.byKey(const Key('large-vault')));
      await create(tester);
      expect(backend.createSyncedCalls, [(true, true)]);
    });

    testWidgets('on pyxisOS can only be an ordinary one', (tester) async {
      debugOverridePyxisOs = true;
      final (_, app) = await start(tester);
      await app.pickFolderForNewOrExisting();
      await show(tester, CreateVaultScreen(controller: app));
      expect(find.byKey(const Key('create-synced')), findsNothing);
    });
  });

  testWidgets('details of a synced vault, and a copy with a single file', (
    tester,
  ) async {
    final (backend, app) = await unlocked(tester, sync: _status());
    await show(tester, ContainerScreen(app: app));
    expect(find.textContaining('hides how full it is'), findsOneWidget);
    expect(find.text('Container capacity'), findsNothing);
    expect(find.textContaining('Container pages'), findsNothing);
    await tap(tester, find.text('Run integrity check'));
    expect(find.text('Completely'), findsOneWidget);

    await tap(tester, find.byKey(const Key('open-convert')));
    expect(find.text('Copy Into a Single-File Vault'), findsOneWidget);
    expect(find.byKey(const Key('hide-used')), findsNothing);
    expect(find.byKey(const Key('large-vault')), findsNothing);
    await tap(tester, find.byKey(const Key('convert-run')));
    expect(find.textContaining('Enter the password'), findsOneWidget);
    await tester.enterText(
      find.byKey(const Key('convert-password')),
      _password,
    );
    await tap(tester, find.byKey(const Key('convert-run')));
    expect(find.byKey(const Key('convert-done')), findsOneWidget);
    final call = backend.convertCalls.single;
    expect(call, ('/tmp/recovered', _password, false, true, false));
  });

  testWidgets('a synced vault gets a new master key as a copy', (tester) async {
    final (backend, app) = await unlocked(tester, sync: _status());
    await show(tester, ContainerScreen(app: app));
    await tap(tester, find.byKey(const Key('open-new-key')));
    expect(find.text('Copy With a New Master Key'), findsOneWidget);
    expect(find.byKey(const Key('hide-used')), findsOneWidget);
    await tester.enterText(
      find.byKey(const Key('convert-password')),
      _password,
    );
    await tap(tester, find.byKey(const Key('convert-run')));
    final call = backend.convertCalls.single;
    expect(call, ('/tmp/recovered', _password, true, true, false));
    expect(find.textContaining('new master key and no'), findsOneWidget);
  });

  testWidgets('a move is only made after a word about the sync app', (
    tester,
  ) async {
    final (backend, app) = await start(tester, platform: 'android');
    backend.vaults = [FakePyxisBackend.vaultItem('/sdcard/Photos')];
    await app.refreshVaults();
    await show(tester, StartScreen(controller: app));
    for (final choice in ['Cancel', 'Choose folder…']) {
      await tap(tester, find.byTooltip('More actions'));
      await tap(tester, find.text('Move…'));
      expect(find.textContaining('stays in the old folder'), findsOneWidget);
      await tap(tester, find.text(choice));
      expect(app.statusBanner != null, choice != 'Cancel');
    }
  });

  test('a recovery says what the new vault does not have', () {
    FfiSalvageView report({FfiSyncStatus? sync, bool keyfile = false}) =>
        FfiSalvageView(
          dest: '/new',
          usedOlderGeneration: false,
          recovered: const [],
          partialRecovered: const [],
          lost: const [],
          partialSkipped: const [],
          syncStatus: sync,
          droppedKeyfile: keyfile,
        );
    expect(notRecovered(report()), isEmpty);
    expect(notRecovered(report(sync: _status())), isEmpty);
    final notes = notRecovered(
      report(sync: _status(others: 1, unread: 2), keyfile: true),
    );
    expect(notes, hasLength(3));
    expect(notes[0], contains('what other devices saved'));
    expect(notes[1], contains('2 saved changes'));
    expect(notes[2], contains('without the keyfile'));
  });

  testWidgets('a copy for a synced folder on Android has a name', (
    tester,
  ) async {
    final (backend, app) = await unlocked(tester, platform: 'android');
    await show(tester, ConvertScreen(app: app, toSynced: true));
    await tester.enterText(
      find.byKey(const Key('convert-password')),
      _password,
    );
    await tap(tester, find.byKey(const Key('hide-used')));
    await tap(tester, find.byKey(const Key('large-vault')));
    await tap(tester, find.byKey(const Key('convert-run')));
    expect(find.textContaining('Enter a name'), findsOneWidget);
    expect(backend.convertCalls, isEmpty);
    await tester.enterText(
      find.widgetWithText(TextField, 'Name of the new vault'),
      'Synced',
    );
    final holds = <bool>[];
    app.autoLock.onHoldChanged = holds.add;
    final copied = Completer<void>();
    backend.convertAnswer = copied.future;
    await tester.tap(find.byKey(const Key('convert-run')));
    await tester.pump();
    final note = find.textContaining('Stay in Pyxis');
    expect(note, findsOneWidget);
    expect(holds, [true]);
    copied.complete();
    await tester.pumpAndSettle();
    expect(note, findsNothing);
    expect(holds, [true, false]);
    expect(find.byKey(const Key('convert-done')), findsOneWidget);
    final (dest, _, toSynced, hideUsed, large) = backend.convertCalls.single;
    expect(dest, contains('Synced'));
    expect(toSynced, isTrue);
    expect((hideUsed, large), (false, true));
  });

  testWidgets('only a copy for a synced folder can go to a server', (
    tester,
  ) async {
    final (backend, app) = await unlocked(tester, platform: 'android');
    backend.remoteCopyFolder = 'media';
    Future<void> copy({required bool toSynced}) async {
      await show(tester, ConvertScreen(app: app, toSynced: toSynced));
      await tester.enterText(
        find.widgetWithText(TextField, 'Name of the new vault'),
        'Trip',
      );
      await tester.enterText(
        find.byKey(const Key('convert-password')),
        _password,
      );
      await tap(tester, find.byKey(const Key('convert-place')));
    }

    await copy(toSynced: false);
    expect(find.textContaining('a server'), findsNothing);
    await tap(tester, find.text('Choose folder…').last);
    expect(find.textContaining('SFTP-SAF'), findsNothing);

    await copy(toSynced: true);
    await tap(tester, find.text('Choose folder, or a server…').last);
    expect(find.textContaining('SFTP-SAF'), findsOneWidget);
    await tap(tester, find.byKey(const Key('convert-run')));
    expect(backend.lastRecoverPlace, 'pick');
    // The button is far below it.
    expect(
      find.textContaining('"Trip" in the folder "media"').hitTestable(),
      findsOneWidget,
    );
    expect(find.textContaining('in the list of vaults'), findsOneWidget);
  });

  testWidgets('pyxisOS offers no copy with the other layout', (tester) async {
    debugOverridePyxisOs = true;
    final (_, app) = await unlocked(tester);
    await show(tester, ContainerScreen(app: app));
    expect(find.text('Container capacity'), findsOneWidget);
    expect(find.byKey(const Key('open-convert')), findsNothing);
  });

  testWidgets('settings offer no rekey for a synced vault', (tester) async {
    for (final sync in [null, _status()]) {
      final (_, app) = await unlocked(tester, sync: sync);
      await show(tester, SettingsScreen(app: app));
      await tester.scrollUntilVisible(
        find.widgetWithText(FilledButton, 'Change password'),
        300,
        scrollable: find
            .descendant(
              of: find.byType(ListView),
              matching: find.byType(Scrollable),
            )
            .first,
      );
      final rekey = sync == null ? findsOneWidget : findsNothing;
      expect(find.text('Also replace master key (Rekey)'), rekey);
      expect(find.text('Rekey vault…'), rekey);
      expect(
        find.textContaining('an old copy of this vault, copy the vault'),
        sync == null ? findsNothing : findsOneWidget,
      );
    }
  });

  testWidgets('the vault says what is not here yet', (tester) async {
    final (backend, app) = await unlocked(tester);
    final browser = BrowserController(app);
    addTearDown(browser.dispose);
    var opened = 0;
    Future<void> open(FfiSyncStatus? sync, List<FfiMergeCopy> copies) {
      backend.fakeSync = sync;
      backend.fakeCopies = copies;
      return show(
        tester,
        VaultShell(app: app, browser: browser, onOpenMerge: () => opened++),
      );
    }

    final banner = find.byKey(const Key('conflict-copy-banner'));
    final merge = find.text('Merge…');
    await open(_status(), const []);
    expect(banner, findsNothing);

    await open(_status(unread: 1, missing: ['a', 'b']), const []);
    expect(find.textContaining('not completely synced'), findsOneWidget);
    expect(find.textContaining('data of 2 files'), findsOneWidget);
    expect(merge, findsNothing);
    await tester.tap(find.byTooltip('Dismiss'));
    await tester.pumpAndSettle();
    expect(banner, findsNothing);

    await open(_status(others: 1), const [_otherDevice]);
    expect(find.textContaining('Another device changed'), findsOneWidget);
    expect(find.textContaining('conflict cop'), findsNothing);
    await tester.tap(merge);
    await tester.pumpAndSettle();
    expect(opened, 1);
    expect(banner, findsNothing);

    await open(
      _status(bothKept: ['a', 'a (conflict 1)', 'b', 'b (conflict 2)', 'c']),
      const [],
    );
    expect(find.textContaining('a, a (conflict 1), b, b'), findsOneWidget);
    expect(find.textContaining('and 1 more'), findsOneWidget);
    expect(merge, findsNothing);
    await tester.tap(find.byTooltip('Dismiss'));

    // Something arrives while the vault is open.
    Future<void> comeBack() async {
      for (final state in [
        AppLifecycleState.inactive,
        AppLifecycleState.resumed,
      ]) {
        tester.binding.handleAppLifecycleStateChanged(state);
      }
      await tester.pumpAndSettle();
    }

    await comeBack();
    expect(banner, findsNothing);
    backend.fakeSync = _status(others: 1);
    backend.fakeCopies = const [_otherDevice];
    await comeBack();
    expect(find.textContaining('Another device changed'), findsOneWidget);
    await tester.tap(merge);
    await comeBack();
    expect(banner, findsNothing);
    // Another change, with the same words.
    backend.fakeCopies = const [
      FfiMergeCopy(
        path: '/vault/roots/2.pxr',
        name: '',
        isFolder: false,
        isOtherDevice: true,
        needsPassword: false,
        needsKeyfile: false,
      ),
    ];
    await comeBack();
    expect(find.textContaining('Another device changed'), findsOneWidget);
  });

  testWidgets('cleaning up asks first', (tester) async {
    FfiCleanupDetails details({int unread = 0}) => FfiCleanupDetails(
      currentBytes: BigInt.from(90 << 20),
      proposedBytes: BigInt.from(30 << 20),
      writtenBytes: BigInt.from(4 << 20),
      unread: BigInt.from(unread),
    );
    final (backend, app) = await unlocked(tester, sync: _status());
    final button = find.byKey(const Key('clean-up'));
    final confirm = find.byKey(const Key('clean-up-confirm'));
    await show(tester, ContainerScreen(app: app));
    expect(find.textContaining('nothing to delete'), findsOneWidget);

    backend.fakeCleanup = details();
    await show(tester, ContainerScreen(app: app));
    expect(find.textContaining('save 60'), findsOneWidget);
    await tap(tester, button);
    expect(find.textContaining('all your devices have synced'), findsOneWidget);
    expect(find.byKey(const Key('drop-unread')), findsNothing);
    await tap(tester, find.text('Cancel'));
    expect(backend.cleanUpCalls, isEmpty);

    // One arrived since the numbers on the button were worked out.
    backend.fakeCleanup = details(unread: 1);
    await tap(tester, button);
    await tap(tester, confirm);
    expect(backend.cleanUpCalls, [false]);
    backend.fakeCleanup = details(unread: 1);
    await show(tester, ContainerScreen(app: app));
    await tap(tester, button);
    await tap(tester, find.byKey(const Key('drop-unread')));
    await tap(tester, confirm);
    expect(backend.cleanUpCalls, [false, true]);
    expect(find.textContaining('Cleaned up.'), findsOneWidget);
    expect(find.textContaining('nothing to delete'), findsOneWidget);
  });

  testWidgets('what another device saved is merged and gone', (tester) async {
    final (backend, app) = await unlocked(tester, sync: _status(others: 1));
    backend.fakeCopies = [_otherDevice];
    backend.openMergeAnswer = (path, password) {
      expect((path, password), (_otherDevice.path, null));
      return FfiMergePreview(
        inTrash: BigInt.zero,
        sameVault: true,
        complete: true,
        nothingNew: false,
        added: const ['new.txt'],
        updated: const [],
        deleted: const [],
        renamed: const [],
        retagged: BigInt.zero,
        conflicts: const [],
        unsure: const [],
        skipped: BigInt.zero,
        tagsLeftOut: BigInt.zero,
        bytes: BigInt.from(2048),
      );
    };
    backend.onRunMerge = (_, _) => backend.fakeCopies = [];
    await show(tester, MergeScreen(app: app));
    expect(find.text('Changes from another device'), findsOneWidget);
    await tap(tester, find.text('Compare…'));
    await tap(tester, find.byKey(const Key('merge-run')));
    expect(find.textContaining('from the other device'), findsOneWidget);
    expect(find.textContaining('delete'), findsNothing);
    expect(find.text('Changes from another device'), findsNothing);
  });

  final library = resolveTestFfiLibrary();
  test(
    'a synced vault is made, converted and reopened over FFI',
    () async {
      await initPyxisBridge(libraryPath: library);
      final root = await Directory.systemTemp.createTemp('pyxis_synced_');
      final config = await Directory('${root.path}/cfg').create();
      final vault = await Directory('${root.path}/vault').create();
      final app = createApp(configDir: config.path, dataDir: config.path);
      try {
        await app.selectFolderPath(path: vault.path);
        await app.createSyncedVault(
          password: _password,
          hideUsed: true,
          large: true,
        );
        expect(File('${vault.path}/vault.pxc').existsSync(), isFalse);
        final source = File('${root.path}/hello.txt')
          ..writeAsStringSync('hello');
        app.onDragDrop(kind: 'drop', paths: [source.path]);
        await app.importDropped(prefix: '', wipe: false);
        final details = await app.vaultDetails();
        expect(details.synced!.hideUsed, isTrue);
        expect(details.synced!.large, isTrue);
        expect(details.synced!.totalBytes, greaterThan(BigInt.from(1 << 20)));
        final sync = await app.syncStatus();
        expect((sync!.unread, sync.others), (BigInt.zero, BigInt.zero));
        expect(sync.missing, isEmpty);
        expect(await app.cleanupDetails(), isNotNull);
        await app.cleanUp(dropUnread: false);
        expect(await app.cleanupDetails(), isNull);
        expect((await app.listEntries()).entries, hasLength(1));

        final single = '${root.path}/single';
        await app.convertVault(
          dest: single,
          password: _password,
          toSynced: false,
          hideUsed: true,
          large: false,
        );
        await app.lock();
        await app.selectFolderPath(path: single);
        await app.unlock(password: _password);
        expect((await app.vaultDetails()).synced, isNull);
        final entry = (await app.listEntries()).entries.single;
        expect((entry.name, entry.size), ('hello.txt', BigInt.from(5)));
        expect((await app.checkContainer()).fullyOk, isTrue);
      } finally {
        await app.shutdown();
        await root.delete(recursive: true);
      }
    },
    skip: library == null ? 'The FFI library is not built.' : false,
  );
}
