import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/pyxis_os_import_screen.dart';
import 'package:pyxis/features/auth/pyxis_os_recover_screen.dart';
import 'package:pyxis/features/auth/pyxis_os_screens.dart';
import 'package:pyxis/platform/pyxis_os.dart';
import 'package:pyxis/platform/pyxis_os_sticks.dart';

import 'fake_backend.dart';

PyxisOsVolume _volume(
  String uuid, {
  String filesystem = 'vfat',
  List<String> vaults = const [],
  bool phrase = false,
}) => PyxisOsVolume(
  device: '/dev/$uuid',
  uuid: uuid,
  filesystem: filesystem,
  vaults: [
    for (final name in vaults)
      PyxisOsVault(
        device: '/dev/$uuid',
        uuid: uuid,
        directory: name,
        filesystem: filesystem,
        hasPhraseFiles: phrase,
      ),
  ],
);

/// Sticks and mounts the way sysd keeps them: a stick is blocked again only
/// when its last mounted volume is ejected.
class _FakeSysd {
  _FakeSysd(this.sticks) : allowed = {...sticks.keys};

  final Map<String, List<PyxisOsVolume>> sticks;
  final Set<String> allowed;
  final Set<String> ejected = {};
  final List<String> log = [];
  SysdError? ejectError;
  Completer<void>? holdEject;

  List<PyxisOsVolume> get _mounted => [
    for (final MapEntry(:key, :value) in sticks.entries)
      if (allowed.contains(key))
        for (final volume in value)
          if (!ejected.contains(volume.uuid)) volume,
  ];

  Future<List<PyxisOsStick>> listSticks() async => [
    for (final (id, name) in sticks.keys.indexed)
      PyxisOsStick(
        id: id,
        allowed: allowed.contains(name),
        storageOnly: true,
        name: name,
        serial: name,
      ),
  ];

  Future<void> allow(int id) async => allowed.add(sticks.keys.elementAt(id));

  Future<List<PyxisOsVolume>> mountAll({
    Duration wait = Duration.zero,
    Set<String> known = const {},
  }) async {
    log.add('mount all');
    ejected.clear();
    return _mounted;
  }

  Future<List<PyxisOsVolume>> listMounted() async {
    log.add('list mounted');
    return _mounted;
  }

  Future<bool> eject(String uuid) async {
    log.add('eject $uuid');
    await holdEject?.future;
    if (ejectError != null) throw ejectError!;
    ejected.add(uuid);
    final stick = sticks.entries.firstWhere(
      (entry) => entry.value.any((volume) => volume.uuid == uuid),
    );
    if (!stick.value.every((volume) => ejected.contains(volume.uuid))) {
      return false;
    }
    allowed.remove(stick.key);
    return true;
  }
}

/// Every sysd call that is not faked fails at once.
final class _NoSysd extends IOOverrides {
  @override
  Future<Socket> socketConnect(
    dynamic host,
    int port, {
    dynamic sourceAddress,
    int sourcePort = 0,
    Duration? timeout,
  }) async => throw const SocketException('no pyxis-sysd in tests');
}

void main() {
  late FakePyxisBackend backend;
  late PyxisAppController app;

  setUp(() {
    IOOverrides.global = _NoSysd();
    backend = FakePyxisBackend();
    app = PyxisAppController(backend);
  });
  tearDown(() async {
    IOOverrides.global = null;
    debugOverridePyxisOs = null;
    app.dispose();
    await backend.shutdown();
  });

  Future<void> pumpPanel(WidgetTester tester, _FakeSysd sysd) async {
    tester.view.physicalSize = const Size(1280, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPyxisTheme(),
        home: ListenableBuilder(
          listenable: app,
          builder: (context, _) => Scaffold(
            body: Column(
              children: [
                if (app.error != null) Text(app.error!.message),
                PyxisOsSticksPanel(
                  controller: app,
                  loadSticks: sysd.listSticks,
                  allowStickFn: sysd.allow,
                  loadVolumes: sysd.mountAll,
                  loadMountedVolumes: sysd.listMounted,
                  ejectVolumeFn: sysd.eject,
                ),
              ],
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    sysd.log.clear();
  }

  Future<void> press(
    WidgetTester tester,
    LogicalKeyboardKey key, {
    bool shift = false,
  }) async {
    if (shift) await tester.sendKeyDownEvent(LogicalKeyboardKey.shiftLeft);
    await tester.sendKeyEvent(key);
    if (shift) await tester.sendKeyUpEvent(LogicalKeyboardKey.shiftLeft);
    await tester.pumpAndSettle();
  }

  bool focusIsIn(Finder finder) {
    final focused = FocusManager.instance.primaryFocus?.context;
    if (focused == null) return false;
    final targets = finder.evaluate().toSet();
    var found = targets.contains(focused);
    focused.visitAncestorElements((element) {
      found = found || targets.contains(element);
      return !found;
    });
    return found;
  }

  Finder vaultTile(String name) => find.widgetWithText(ListTile, name);
  Finder button<T extends Widget>(String text) =>
      find.widgetWithText(T, text);
  final moreActions = find.byWidgetPredicate(
    (w) => w is IconButton && w.tooltip == 'More actions',
  );

  group('eject', () {
    testWidgets('by keys alone: the stick is blocked again and focused', (
      tester,
    ) async {
      final sysd = _FakeSysd({
        'Kingston': [
          _volume('AAAA-1111', vaults: ['Photos']),
        ],
      });
      await pumpPanel(tester, sysd);
      expect(find.text('USB stick (VFAT · AAAA-1111)'), findsOneWidget);
      expect(focusIsIn(vaultTile('Photos')), isTrue);

      await press(tester, LogicalKeyboardKey.tab, shift: true);
      expect(focusIsIn(button<TextButton>('Eject')), isTrue);
      await press(tester, LogicalKeyboardKey.space);

      expect(sysd.log, ['eject AAAA-1111']);
      expect(find.text('Photos'), findsNothing);
      expect(app.osVolumes, isEmpty);
      expect(find.text('You can unplug the USB stick now.'), findsOneWidget);
      expect(focusIsIn(button<OutlinedButton>('Use Kingston')), isTrue);

      // Enter allows it again, and its vault has the focus.
      await press(tester, LogicalKeyboardKey.enter);
      expect(focusIsIn(vaultTile('Photos')), isTrue);
      expect(find.text('You can unplug the USB stick now.'), findsNothing);
    });

    testWidgets('a refusal shows why and what is still mounted', (
      tester,
    ) async {
      final sysd = _FakeSysd({
        'Kingston': [
          _volume('AAAA-1111', vaults: ['Photos']),
        ],
      })..ejectError = const SysdError(
        'conflict',
        'a vault exposure is active on this volume',
      );
      await pumpPanel(tester, sysd);

      await tester.tap(button<TextButton>('Eject'));
      await tester.pumpAndSettle();

      expect(sysd.log, ['eject AAAA-1111', 'mount all']);
      expect(
        find.text('a vault exposure is active on this volume'),
        findsOneWidget,
      );
      expect(find.textContaining('You can unplug'), findsNothing);
      expect(focusIsIn(vaultTile('Photos')), isTrue);
    });

    testWidgets('one of two volumes does not claim the stick can be unplugged', (
      tester,
    ) async {
      final sysd = _FakeSysd({
        'Kingston': [
          _volume('AAAA-1111', vaults: ['Photos']),
          _volume('BBBB-2222', filesystem: 'ext4', vaults: ['Archive']),
        ],
      });
      await pumpPanel(tester, sysd);

      await tester.tap(button<TextButton>('Eject').first);
      await tester.pumpAndSettle();

      // Not mounted again by the refresh.
      expect(sysd.log, ['eject AAAA-1111', 'list mounted']);
      expect(find.text('Photos'), findsNothing);
      expect(find.text('Archive'), findsOneWidget);
      expect(find.textContaining('You can unplug'), findsNothing);
      expect(find.textContaining('eject that one too'), findsOneWidget);
      // An ext4 vault can't be opened, so there is no next step.
      expect(focusIsIn(button<TextButton>('Look for sticks again')), isTrue);

      await tester.tap(button<TextButton>('Eject'));
      await tester.pumpAndSettle();
      expect(find.text('You can unplug the USB stick now.'), findsOneWidget);
      expect(find.text('Use Kingston'), findsOneWidget);
    });

    testWidgets('leaves another stick open and focuses its vault', (
      tester,
    ) async {
      final sysd = _FakeSysd({
        'Kingston': [
          _volume('AAAA-1111', vaults: ['Photos']),
        ],
        'SanDisk': [
          _volume('BBBB-2222', vaults: ['Work']),
        ],
      });
      await pumpPanel(tester, sysd);

      await tester.tap(button<TextButton>('Eject').first);
      await tester.pumpAndSettle();

      expect(find.text('You can unplug the USB stick now.'), findsOneWidget);
      expect(find.text('Use Kingston'), findsOneWidget);
      expect(focusIsIn(vaultTile('Work')), isTrue);
    });

    test('ejectVolume names the volume and reports a blocked stick', () async {
      final requests = <Map<String, Object?>>[];
      Future<bool> eject(Map<String, dynamic> reply) => ejectVolume(
        'AAAA-1111',
        call: (request, {timeout = Duration.zero}) async {
          requests.add(request);
          return reply;
        },
      );
      expect(await eject({'unmounted': true, 'usb_blocked': true}), isTrue);
      expect(await eject({'unmounted': true, 'usb_blocked': false}), isFalse);
      expect(await eject({}), isFalse);
      expect(requests.first, {'op': 'device_eject', 'uuid': 'AAAA-1111'});
    });
  });

  testWidgets('nothing is offered while busy', (tester) async {
    final sysd = _FakeSysd({
      'Kingston': [
        _volume('AAAA-1111', vaults: ['Photos']),
      ],
      'SanDisk': [_volume('BBBB-2222')],
    });
    await pumpPanel(tester, sysd);

    void expectEnabled(bool enabled) {
      for (final button in tester.widgetList<ButtonStyleButton>(
        find.bySubtype<ButtonStyleButton>(),
      )) {
        expect(button.enabled, enabled, reason: '$button');
      }
      expect(
        tester.widget<IconButton>(moreActions).onPressed,
        enabled ? isNotNull : isNull,
      );
      expect(
        tester.widget<ListTile>(vaultTile('Photos')).onTap,
        enabled ? isNotNull : isNull,
      );
    }

    void setBusy(bool busy) => app
      ..busy = busy
      ..error = PyxisUiError(message: '')
      ..clearError();

    expectEnabled(true);
    setBusy(true);
    await tester.pump();
    expectEnabled(false);
    setBusy(false);
    await tester.pump();
    expectEnabled(true);

    sysd.holdEject = Completer();
    await tester.tap(button<TextButton>('Eject').first);
    await tester.pump();
    expectEnabled(false);
    sysd.holdEject!.complete();
    await tester.pumpAndSettle();
    expect(find.text('You can unplug the USB stick now.'), findsOneWidget);
  });

  group('vault rows', () {
    testWidgets('Enter opens the first vault', (tester) async {
      await pumpPanel(
        tester,
        _FakeSysd({
          'Kingston': [
            _volume('AAAA-1111', vaults: ['Photos', 'Work']),
          ],
        }),
      );
      await press(tester, LogicalKeyboardKey.enter);
      expect(backend.selectedPath, '/run/pyxis/mounts/AAAA-1111/Photos');
    });

    testWidgets('the menu works by keys alone', (tester) async {
      await pumpPanel(
        tester,
        _FakeSysd({
          'Kingston': [
            _volume('AAAA-1111', vaults: ['Photos']),
          ],
          'SanDisk': [_volume('BBBB-2222')],
        }),
      );
      expect(find.text('Import to another stick'), findsNothing);

      await press(tester, LogicalKeyboardKey.tab);
      expect(focusIsIn(moreActions), isTrue);
      await press(tester, LogicalKeyboardKey.enter);
      final import = button<MenuItemButton>('Import to another stick');
      final recover = button<MenuItemButton>('Recover damaged vault');
      expect(focusIsIn(import), isTrue);

      await press(tester, LogicalKeyboardKey.escape);
      expect(import, findsNothing);
      expect(focusIsIn(moreActions), isTrue);

      await press(tester, LogicalKeyboardKey.space);
      await press(tester, LogicalKeyboardKey.arrowDown);
      expect(focusIsIn(recover), isTrue);
      await press(tester, LogicalKeyboardKey.enter);
      expect(find.byType(PyxisOsRecoverScreen), findsOneWidget);

      await press(tester, LogicalKeyboardKey.escape);
      expect(find.byType(PyxisOsRecoverScreen), findsNothing);
      expect(focusIsIn(vaultTile('Photos')), isTrue);

      // The keys scripts/verify-qemu.py sends (run_import_flow).
      await press(tester, LogicalKeyboardKey.tab);
      await press(tester, LogicalKeyboardKey.enter);
      await press(tester, LogicalKeyboardKey.enter);
      expect(find.byType(PyxisOsImportScreen), findsOneWidget);
    });

    testWidgets('an action that needs a writable stick is not offered without', (
      tester,
    ) async {
      final sysd = _FakeSysd({
        'Kingston': [
          _volume('AAAA-1111', filesystem: 'ext4', vaults: ['Archive']),
        ],
      });
      await pumpPanel(tester, sysd);
      expect(moreActions, findsNothing);

      sysd.sticks['SanDisk'] = [_volume('BBBB-2222')];
      sysd.allowed.add('SanDisk');
      await tester.tap(find.text('Look for sticks again'));
      await tester.pumpAndSettle();
      await tester.tap(moreActions);
      await tester.pumpAndSettle();
      expect(find.text('Import to another stick'), findsOneWidget);
      expect(find.text('Recover damaged vault'), findsOneWidget);
    });

    testWidgets('a phrase folder is shown as unchecked', (tester) async {
      await pumpPanel(
        tester,
        _FakeSysd({
          'Kingston': [
            _volume('AAAA-1111', vaults: ['Photos'], phrase: true),
            _volume('BBBB-2222', vaults: ['Work']),
          ],
        }),
      );
      expect(
        find.text('On a USB stick · Phrase folder found, not checked yet'),
        findsOneWidget,
      );
      expect(find.text('On a USB stick'), findsOneWidget);
    });
  });

  group('recovery from the start screen', () {
    const vault = PyxisOsVault(
      device: '/dev/sda1',
      uuid: 'AAAA-1111',
      directory: 'Photos',
      filesystem: 'vfat',
    );
    final password = find.byKey(const Key('recover-password-field'));

    testWidgets('shows the phrase, and a wrong password can be typed again', (
      tester,
    ) async {
      final ops = <Object?>[];
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: PyxisOsRecoverScreen(
            controller: app,
            source: vault,
            existingFolders: const ['Photos'],
            loadPhrase: (_) async =>
                const PhraseResult('shown', 'blue heron at noon'),
            sysd: (request, {timeout = Duration.zero}) async {
              ops.add(request['op']);
              return {
                'result': 'ok',
                'uuid': vault.uuid,
                'mount_point': '/run/pyxis/vaults/${vault.uuid}',
              };
            },
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('blue heron at noon'), findsOneWidget);

      await tester.enterText(password, 'wrong-password');
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pumpAndSettle();
      expect(ops, isEmpty);
      expect(app.error?.code, 'wrong-password');
      expect(password, findsOneWidget);
      expect(focusIsIn(password), isTrue);

      await tester.enterText(password, 'correct-horse-battery');
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pumpAndSettle();
      expect(ops, ['session_unlock', 'vault_expose']);
      expect(backend.lastRecoverSource, vault.readOnlyPath);
      expect(find.byKey(const Key('recover-summary-view')), findsOneWidget);
      app.autoLock.setUnlocked(false);
    });

    testWidgets('a failure goes back to a fresh list', (tester) async {
      debugOverridePyxisOs = true;
      final sysd = _FakeSysd({
        'Kingston': [
          _volume('AAAA-1111', vaults: ['Photos']),
        ],
      });
      await pumpPanel(tester, sysd);
      await press(tester, LogicalKeyboardKey.tab);
      await press(tester, LogicalKeyboardKey.enter);
      await press(tester, LogicalKeyboardKey.enter);
      expect(find.text('Your phrase could not be shown'), findsOneWidget);

      await tester.enterText(password, 'correct-horse-battery');
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pumpAndSettle();

      expect(find.byType(PyxisOsRecoverScreen), findsNothing);
      expect(
        find.text('pyxisOS could not recover the vault. Try again.'),
        findsOneWidget,
      );
      expect(sysd.log, ['mount all']);
      expect(focusIsIn(vaultTile('Photos')), isTrue);
    });
  });
}
