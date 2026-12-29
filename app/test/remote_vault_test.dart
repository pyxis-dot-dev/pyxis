import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/auth_screens.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/features/container/container_screen.dart';
import 'package:pyxis/features/container/remote_vault.dart';
import 'package:pyxis/features/settings/settings_screen.dart';
import 'package:pyxis/media/media_cache.dart';

import 'fake_backend.dart';

const _password = 'correct-horse-battery';

const _unreachable = FfiError(
  code: 'unreachable',
  message: "The place where this vault is stored can't be reached.",
  hint: 'Check the internet connection.',
  detail: '',
);

const _cancelled = FfiError(
  code: 'cancelled',
  message: 'Cancelled.',
  hint: '',
  detail: '',
);

void main() {
  Future<(FakePyxisBackend, PyxisAppController)> start(
    WidgetTester tester,
  ) async {
    tester.view.physicalSize = const Size(1000, 3000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final backend = FakePyxisBackend(platform: 'android')
      ..hasRecoveryKey = true
      ..remote = FfiRemoteDetails(
        name: 'Photos',
        cachedBytes: BigInt.from(3 * 1024 * 1024),
        needsPermission: true,
      );
    final app = PyxisAppController(backend);
    addTearDown(() async {
      app.dispose();
      await backend.shutdown();
    });
    return (backend, app);
  }

  Future<void> show(
    WidgetTester tester,
    PyxisAppController app,
    Widget Function() screen,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPyxisTheme(),
        home: ListenableBuilder(listenable: app, builder: (_, _) => screen()),
      ),
    );
    await tester.pumpAndSettle();
  }

  Future<void> tap(WidgetTester tester, Finder what) async {
    await tester.ensureVisible(what);
    await tester.tap(what);
    await tester.pumpAndSettle();
  }

  testWidgets('a vault on a server is chosen after a word about it', (
    tester,
  ) async {
    final (backend, app) = await start(tester);
    await show(tester, app, () => StartScreen(controller: app));
    final open = find.byKey(const Key('open-remote-vault'));
    await tap(tester, open);
    expect(find.textContaining('never goes online'), findsOneWidget);
    await tap(tester, find.text('Cancel'));
    expect(app.screen, AppScreen.start);

    await tap(tester, open);
    backend.nextError = _unreachable;
    await tap(tester, find.text('Choose folder…'));
    expect(app.screen, AppScreen.start);
    expect(app.error?.code, 'unreachable');

    await tap(tester, open);
    backend.nextError = _cancelled;
    await tap(tester, find.text('Choose folder…'));
    expect(app.error, isNull);

    await tap(tester, open);
    await tap(tester, find.text('Choose folder…'));
    expect(app.screen, AppScreen.unlock);
    expect(app.busy, isFalse);
  });

  testWidgets('waiting for the server can be cancelled', (tester) async {
    final (backend, app) = await start(tester);
    final answer = Completer<void>();
    backend.remoteAnswer = answer.future;
    await show(tester, app, () => StartScreen(controller: app));
    final picked = app.pickRemoteVault();
    backend.events.add(
      PyxisEvent.progress(
        label: 'Checking what is new in the vault…',
        done: BigInt.one,
        total: BigInt.two,
        cancellable: true,
        bytes: false,
      ),
    );
    await tester.pump();
    await tester.pump();
    await tester.tap(find.text('Cancel'));
    expect(backend.cancelCalls, 1);
    backend.nextError = _cancelled;
    answer.complete();
    await picked;
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('progress-panel')), findsNothing);
    expect(app.error, isNull);
  });

  testWidgets('the list tells it from other vaults and can lose it', (
    tester,
  ) async {
    final (backend, app) = await start(tester);
    backend.vaults = [
      FakePyxisBackend.vaultItem('Here', kind: 'app', place: 'Inside Pyxis'),
      FakePyxisBackend.vaultItem(
        FakePyxisBackend.remotePath,
        name: 'Photos',
        kind: 'remote',
      ),
    ];
    await app.refreshVaults();
    await show(tester, app, () => StartScreen(controller: app));
    expect(find.text('On a server'), findsOneWidget);
    Finder menu(String id) => find.byKey(Key('vault-actions-$id'));
    final remove = find.text('Remove from the list…');
    // One in the app's own folder is always there.
    await tap(tester, menu('Here'));
    expect(find.text('Move…'), findsOneWidget);
    expect(find.text('Delete vault…'), findsOneWidget);
    expect(remove, findsNothing);
    await tap(tester, menu('Here'));
    // The other one is not on this device.
    await tap(tester, menu(FakePyxisBackend.remotePath));
    expect(find.text('Move…'), findsNothing);
    expect(find.text('Delete vault…'), findsNothing);
    expect(find.text('Copy path'), findsNothing);
    await tap(tester, remove);
    await tap(tester, find.text('Cancel'));
    expect(backend.forgotten, isEmpty);
    await tap(tester, menu(FakePyxisBackend.remotePath));
    await tap(tester, remove);
    await tap(tester, find.widgetWithText(FilledButton, 'Remove'));
    expect(backend.forgotten, [FakePyxisBackend.remotePath]);
    expect(find.text('Photos'), findsNothing);
    expect(find.text('Here'), findsOneWidget);
  });

  testWidgets('unlocking it offers only what works', (tester) async {
    final (backend, app) = await start(tester);
    await app.openKnownVault(FakePyxisBackend.remotePath);
    await show(
      tester,
      app,
      () => UnlockScreen(controller: app, onOpenRecover: () {}),
    );
    expect(find.text('Photos'), findsOneWidget);
    expect(find.text('Unlock with Recovery Key…'), findsNothing);
    expect(find.text('Check or recover damaged vault…'), findsNothing);
    final field = find.byType(TextField);
    final unlock = find.widgetWithText(FilledButton, 'Unlock');
    String typed() => tester.widget<TextField>(field).controller!.text;
    await tester.enterText(field, _password);
    backend.nextError = _unreachable;
    await tap(tester, unlock);
    expect(find.textContaining("can't be reached"), findsOneWidget);
    expect(find.textContaining('damaged'), findsNothing);
    expect(typed(), _password);

    // The user, or going to the background, has ended it.
    backend.nextError = _cancelled;
    await tap(tester, unlock);
    expect(app.error, isNull);
    expect(typed(), isEmpty);
    expect(await app.unlockWithPassword(_password), isTrue);
  });

  testWidgets('the open vault can look for changes', (tester) async {
    final (backend, app) = await start(tester);
    await app.pickRemoteVault();
    await app.unlockWithPassword(_password);
    backend.fakeSync = FfiSyncStatus(
      unread: BigInt.one,
      others: BigInt.one,
      missing: const [],
      bothKept: const [],
    );
    final browser = BrowserController(app);
    addTearDown(browser.dispose);
    await show(
      tester,
      app,
      () => VaultShell(app: app, browser: browser, onOpenMerge: () {}),
    );
    expect(find.text('View only'), findsOneWidget);
    expect(find.byTooltip('Add to vault'), findsNothing);
    tester.view.physicalSize = const Size(400, 900);
    await tester.pumpAndSettle();
    expect(find.text('View only'), findsNothing);
    tester.view.physicalSize = const Size(1000, 3000);
    await tester.pumpAndSettle();
    final banner = find.byKey(const Key('conflict-copy-banner'));
    expect(banner, findsOneWidget);
    expect(find.textContaining('has been uploaded'), findsOneWidget);
    expect(find.textContaining('on a computer to merge'), findsOneWidget);
    expect(find.text('Merge…'), findsNothing);
    expect(find.textContaining('only allowed to read'), findsOneWidget);

    backend.fakeSync = FfiSyncStatus(
      unread: BigInt.zero,
      others: BigInt.zero,
      missing: const [],
      bothKept: const [],
    );
    final look = find.byKey(const Key('look-for-changes'));
    backend.nextError = _unreachable;
    await tap(tester, look);
    expect(find.textContaining("can't be reached"), findsOneWidget);
    expect(banner, findsOneWidget);
    await tap(tester, look);
    expect(backend.refreshCalls, 2);
    expect(app.error, isNull);
    // What is left is how it can be changed.
    expect(find.textContaining('on a computer to merge'), findsNothing);
    await tap(tester, find.byTooltip('Dismiss'));
    expect(banner, findsNothing);
  });

  testWidgets('one that can be changed offers to add files', (tester) async {
    final (backend, app) = await start(tester);
    backend.remoteReadOnly = false;
    backend.remote = FfiRemoteDetails(
      name: 'Photos',
      cachedBytes: BigInt.zero,
      needsPermission: false,
    );
    await app.pickRemoteVault();
    await app.unlockWithPassword(_password);
    backend.fakeSync = FfiSyncStatus(
      unread: BigInt.zero,
      others: BigInt.one,
      missing: const [],
      bothKept: const [],
    );
    final browser = BrowserController(app);
    addTearDown(browser.dispose);
    await show(
      tester,
      app,
      () => VaultShell(app: app, browser: browser, onOpenMerge: () {}),
    );
    expect(find.text('View only'), findsNothing);
    expect(find.byTooltip('Add to vault'), findsOneWidget);
    expect(find.byKey(const Key('look-for-changes')), findsOneWidget);
    expect(find.textContaining('Look for changes again'), findsOneWidget);
    expect(find.textContaining('only allowed to read'), findsNothing);

    // Its password is only changed on a computer.
    await show(tester, app, () => SettingsScreen(app: app));
    expect(find.text('Change password'), findsNothing);
    expect(find.textContaining('Recovery Key'), findsNothing);
    await show(tester, app, () => ContainerScreen(app: app));
    expect(find.textContaining('stay in Pyxis'), findsOneWidget);
    expect(find.text('Integrity check'), findsNothing);
    expect(find.text('Other copies'), findsNothing);
  });

  testWidgets('its details offer only what works', (tester) async {
    final (_, app) = await start(tester);
    await app.pickRemoteVault();
    await app.unlockWithPassword(_password);
    await show(tester, app, () => ContainerScreen(app: app));
    expect(find.text('Vault details'), findsOneWidget);
    expect(find.textContaining('choose its folder again'), findsOneWidget);
    for (final title in [
      'Container capacity',
      'Other copies',
      'Duplicate files',
      'Integrity check',
      'Recover into a new vault',
    ]) {
      expect(find.text(title), findsNothing, reason: title);
    }
    expect(find.textContaining('encrypted: ${formatSize(3 << 20)}'), findsOneWidget);
    await tap(tester, find.byKey(const Key('clear-remote-cache')));
    expect(find.textContaining('encrypted: ${formatSize(0)}'), findsOneWidget);
  });

  testWidgets('nothing holds up locking', (tester) async {
    final (backend, app) = await start(tester);
    await app.pickRemoteVault();
    await app.unlockWithPassword(_password);
    await app.lockVault();
    expect(backend.interruptCalls, 1);
    await app.onAppPaused();
    expect(backend.interruptCalls, 2);
  });

  test('only a few previews load at once, the last one first', () async {
    final cache = MediaMemoryCache()..maxThumbLoads = 2;
    final loads = <String, Completer<Uint8List>>{};
    final done = <String>[];
    void ask(String id, {bool isThumb = true}) {
      final bytes = cache.getOrLoad(
        id,
        isThumb: isThumb,
        loader: () => (loads[id] = Completer()).future,
      );
      unawaited(
        bytes.then((_) => done.add(id), onError: (_) => done.add('no $id')),
      );
    }

    'abcd'.split('').forEach(ask);
    ask('photo', isThumb: false);
    await pumpEventQueue();
    expect(loads.keys, ['a', 'b', 'photo']);
    loads['a']!.complete(Uint8List(1));
    await pumpEventQueue();
    expect(loads.keys, ['a', 'b', 'photo', 'd']);

    // Locking ends the wait, and the next vault starts anew.
    cache.clearOnLock(clearFlutterImageCache: false);
    await pumpEventQueue();
    expect(done, ['a', 'no c']);
    loads['b']!.completeError(StateError('locked'));
    loads['d']!.completeError(StateError('locked'));
    await pumpEventQueue();
    'ef'.split('').forEach(ask);
    await pumpEventQueue();
    expect(loads.keys, containsAll(['e', 'f']));
  });

  test('its problems have their own words', () {
    expect(PyxisUiError.from(_unreachable).code, 'unreachable');
    expect(PyxisUiError(code: 'view-only').code, 'view-only');
  });

  testWidgets('a vault in a slow folder shows how far it is, with a Cancel', (
    tester,
  ) async {
    final (backend, app) = await start(tester);
    backend.remote = null;
    app.busy = true;
    // The spinner never settles.
    Future<void> look() => tester.pumpWidget(
      MaterialApp(
        key: UniqueKey(),
        theme: buildPyxisTheme(),
        home: UnlockScreen(controller: app),
      ),
    );
    await look();
    expect(find.byType(RemoteWait), findsNothing);
    app.progress = const ProgressState(
      label: 'Opening the vault…',
      done: 16,
      total: 32,
      cancellable: true,
      bytes: false,
    );
    await look();
    expect(find.text('Opening the vault…'), findsOneWidget);
    expect(find.text('Cancel'), findsOneWidget);
    app
      ..progress = null
      ..busy = false;
  });
}
