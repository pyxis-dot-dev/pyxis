import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/auth_screens.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/platform/pyxis_os.dart';
import 'package:pyxis/platform/pyxis_os_sticks.dart';

import 'fake_backend.dart';

const _degradedWarning =
    "This container's two superblock copies do not both check out. "
    'The vault is open read-only. Check which files are still authentic, '
    'or recover them into a new container.';

/// A [FakePyxisBackend] that appends non-secret step names to [trace] so tests
/// can assert the exact interleaving of backend and `pyxis-sysd` operations.
class _TracingRecoverBackend extends FakePyxisBackend {
  _TracingRecoverBackend(this.trace, {super.initialEntries});

  final List<String> trace;
  bool failUnlockVerified = false;
  int forgetVerifiedCalls = 0;

  @override
  Future<void> lock() async {
    trace.add('backend:lock');
    await super.lock();
  }

  @override
  Future<FfiFolderInfo> selectFolderPath(String path) async {
    trace.add('backend:selectFolderPath:$path');
    return super.selectFolderPath(path);
  }

  @override
  Future<void> verifyPasswordReadonly(String password) async {
    trace.add('backend:verifyPasswordReadonly');
    return super.verifyPasswordReadonly(password);
  }

  @override
  Future<void> unlockVerified(String writablePath) async {
    trace.add('backend:unlockVerified:$writablePath');
    if (failUnlockVerified) {
      throw const FfiError(
        code: 'vault-changed',
        message: 'The vault changed while it was being opened. Unlock it again.',
        hint: '',
        detail: '',
      );
    }
    return super.unlockVerified(writablePath);
  }

  @override
  void forgetVerified() {
    forgetVerifiedCalls++;
    super.forgetVerified();
  }

  @override
  Future<FfiSalvageView> recoverContainerIntoDir({
    required String source,
    required String dest,
    required String sourcePassword,
    required String destPassword,
    required bool includePartial,
  }) async {
    trace.add('backend:recoverContainerIntoDir:$source->$dest');
    return super.recoverContainerIntoDir(
      source: source,
      dest: dest,
      sourcePassword: sourcePassword,
      destPassword: destPassword,
      includePartial: includePartial,
    );
  }
}

void main() {
  tearDown(() {
    debugOverridePyxisOs = null;
  });

  const sourceVault = PyxisOsVault(
    device: '/dev/sda1',
    uuid: 'AAAA-1111',
    directory: 'Photos',
    filesystem: 'vfat',
  );
  const sameVolume = PyxisOsVolume(
    device: '/dev/sda1',
    uuid: 'AAAA-1111',
    filesystem: 'vfat',
    vaults: [sourceVault],
  );
  const secondVolume = PyxisOsVolume(
    device: '/dev/sdb1',
    uuid: 'BBBB-2222',
    filesystem: 'exfat',
    vaults: [],
  );
  const readOnlyExt4Volume = PyxisOsVolume(
    device: '/dev/sdc1',
    uuid: 'CCCC-3333',
    filesystem: 'ext4',
    vaults: [],
  );

  final sampleEntry = FfiEntryInfo(
    id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    name: 'family.jpg',
    size: BigInt.from(4096),
    kind: 'image',
    tags: const [],
  );

  group('F8 PyxisAppController.recoverOsVault orchestration', () {
    test('same-stick recovery from open degraded vault runs exact step order and opens clean vault', () async {
      final trace = <String>[];
      final backend = _TracingRecoverBackend(trace, initialEntries: [sampleEntry])
        ..readOnly = true
        ..vaultWarning = _degradedWarning;
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      // Open the degraded vault first, mirroring an F9 pyxisOS session.
      await app.pickExistingVault();
      expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
      app.osVault = sourceVault;
      app.osExposedUuid = sourceVault.uuid;
      expect(app.screen, AppScreen.vault);
      expect(app.vaultInfo?.readOnly, isTrue);
      trace.clear();

      final sysdCalls = <Map<String, Object?>>[];
      Future<Map<String, dynamic>> fakeSysd(
        Map<String, Object?> req, {
        Duration timeout = const Duration(seconds: 5),
      }) async {
        final copy = Map<String, Object?>.from(req);
        sysdCalls.add(copy);
        final op = copy['op'] as String;
        if (op == 'vault_release') {
          trace.add('sysd:vault_release:${copy['uuid']}');
          return {'result': 'ok'};
        }
        if (op == 'session_unlock') {
          trace.add('sysd:session_unlock');
          return {'result': 'session', 'unlocked': true};
        }
        if (op == 'vault_expose') {
          trace.add(
            'sysd:vault_expose:${copy['device']}:${copy['directory']}:create=${copy['create']}',
          );
          return {
            'result': 'vault_exposed',
            'device': copy['device'],
            'uuid': sameVolume.uuid,
            'directory': copy['directory'],
            'mount_point': '/run/pyxis/vaults/${sameVolume.uuid}',
          };
        }
        if (op == 'session_lock') {
          trace.add('sysd:session_lock');
          return {'result': 'session', 'unlocked': false};
        }
        return {'result': 'ok'};
      }

      final report = await app.recoverOsVault(
        source: sourceVault,
        targetVolume: sameVolume,
        targetName: 'Photos-recovered',
        sourcePassword: 'correct-horse-battery',
        destPassword: 'new-strong-password',
        includePartial: true,
        sysd: fakeSysd,
      );

      expect(report, isNotNull);
      expect(report!.dest, '/run/pyxis/vaults/AAAA-1111');
      expect(report.recovered.length, 1);
      expect(app.error, isNull);
      expect(app.screen, AppScreen.vault);
      expect(app.vaultInfo?.readOnly, isFalse);
      expect(app.vaultInfo?.warning, isNull);
      expect(app.osExposedUuid, 'AAAA-1111');
      expect(app.osVault?.directory, 'Photos-recovered');
      expect(app.osVault?.uuid, 'AAAA-1111');
      expect(backend.unlocked, isTrue);
      expect(backend.lastRecoverIncludePartial, isTrue);

      expect(trace, [
        'backend:lock',
        'sysd:vault_release:AAAA-1111',
        'sysd:vault_expose:/dev/sda1:Photos-recovered:create=true',
        'backend:recoverContainerIntoDir:/run/pyxis/mounts/AAAA-1111/Photos->/run/pyxis/vaults/AAAA-1111',
        'backend:selectFolderPath:/run/pyxis/vaults/AAAA-1111',
        'backend:verifyPasswordReadonly',
        'backend:unlockVerified:/run/pyxis/vaults/AAAA-1111',
      ]);
      expect(sysdCalls.map((c) => c['op']).toList(), [
        'vault_release',
        'vault_expose',
      ]);
      expect(sysdCalls[1]['create'], isTrue);
    });

    test('second-stick recovery from open degraded vault keeps source mounted during recover, then releases old exposure', () async {
      final trace = <String>[];
      final backend = _TracingRecoverBackend(trace, initialEntries: [sampleEntry])
        ..readOnly = true
        ..vaultWarning = _degradedWarning;
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await app.pickExistingVault();
      expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
      app.osVault = sourceVault;
      app.osExposedUuid = sourceVault.uuid;
      trace.clear();

      final sysdCalls = <Map<String, Object?>>[];
      Future<Map<String, dynamic>> fakeSysd(
        Map<String, Object?> req, {
        Duration timeout = const Duration(seconds: 5),
      }) async {
        final copy = Map<String, Object?>.from(req);
        sysdCalls.add(copy);
        final op = copy['op'] as String;
        if (op == 'vault_expose') {
          trace.add(
            'sysd:vault_expose:${copy['device']}:${copy['directory']}:create=${copy['create']}',
          );
          return {
            'result': 'vault_exposed',
            'device': copy['device'],
            'uuid': secondVolume.uuid,
            'directory': copy['directory'],
            'mount_point': '/run/pyxis/vaults/${secondVolume.uuid}',
          };
        }
        if (op == 'vault_release') {
          trace.add('sysd:vault_release:${copy['uuid']}');
          return {'result': 'ok'};
        }
        trace.add('sysd:$op');
        return {'result': 'ok'};
      }

      final report = await app.recoverOsVault(
        source: sourceVault,
        targetVolume: secondVolume,
        targetName: 'Photos',
        sourcePassword: 'correct-horse-battery',
        destPassword: 'correct-horse-battery',
        sysd: fakeSysd,
      );

      expect(report, isNotNull);
      expect(app.error, isNull);
      expect(app.screen, AppScreen.vault);
      expect(app.vaultInfo?.readOnly, isFalse);
      expect(app.osExposedUuid, 'BBBB-2222');
      expect(app.osVault?.uuid, 'BBBB-2222');
      expect(app.osVault?.directory, 'Photos');

      expect(trace, [
        'backend:lock',
        'sysd:vault_expose:/dev/sdb1:Photos:create=true',
        'backend:recoverContainerIntoDir:/run/pyxis/mounts/AAAA-1111/Photos->/run/pyxis/vaults/BBBB-2222',
        'sysd:vault_release:AAAA-1111',
        'backend:selectFolderPath:/run/pyxis/vaults/BBBB-2222',
        'backend:verifyPasswordReadonly',
        'backend:unlockVerified:/run/pyxis/vaults/BBBB-2222',
      ]);
      expect(sysdCalls.map((c) => c['op']).toList(), [
        'vault_expose',
        'vault_release',
      ]);
    });

    test('recovery without an open session calls session_unlock before vault_expose', () async {
      final trace = <String>[];
      final backend = _TracingRecoverBackend(trace, initialEntries: [sampleEntry]);
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      final sysdOps = <String>[];
      Future<Map<String, dynamic>> fakeSysd(
        Map<String, Object?> req, {
        Duration timeout = const Duration(seconds: 5),
      }) async {
        final op = req['op'] as String;
        sysdOps.add(op);
        if (op == 'session_unlock') {
          trace.add('sysd:session_unlock');
          return {'result': 'session', 'unlocked': true};
        }
        if (op == 'vault_expose') {
          trace.add(
            'sysd:vault_expose:${req['device']}:${req['directory']}:create=${req['create']}',
          );
          return {
            'result': 'vault_exposed',
            'mount_point': '/run/pyxis/vaults/${secondVolume.uuid}',
          };
        }
        trace.add('sysd:$op');
        return {'result': 'ok'};
      }

      final report = await app.recoverOsVault(
        source: sourceVault,
        targetVolume: secondVolume,
        targetName: 'Recovered',
        sourcePassword: 'correct-horse-battery',
        destPassword: 'correct-horse-battery',
        sysd: fakeSysd,
      );

      expect(report, isNotNull);
      expect(app.screen, AppScreen.vault);
      expect(app.osExposedUuid, secondVolume.uuid);
      expect(sysdOps, ['session_unlock', 'vault_expose']);
      expect(trace, [
        'sysd:session_unlock',
        'sysd:vault_expose:/dev/sdb1:Recovered:create=true',
        'backend:recoverContainerIntoDir:/run/pyxis/mounts/AAAA-1111/Photos->/run/pyxis/vaults/BBBB-2222',
        'backend:selectFolderPath:/run/pyxis/vaults/BBBB-2222',
        'backend:verifyPasswordReadonly',
        'backend:unlockVerified:/run/pyxis/vaults/BBBB-2222',
      ]);
    });

    test('failing recoverContainerIntoDir releases exposure, locks sysd session, and returns to start screen', () async {
      final trace = <String>[];
      final backend = _TracingRecoverBackend(trace, initialEntries: [sampleEntry])
        ..readOnly = true
        ..vaultWarning = _degradedWarning
        ..recoverIntoDirError = const FfiError(
          code: 'damaged',
          message: 'No authentic superblock was found.',
          hint: '',
          detail: '',
        );
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await app.pickExistingVault();
      expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
      app.osVault = sourceVault;
      app.osExposedUuid = sourceVault.uuid;
      trace.clear();

      final sysdCalls = <Map<String, Object?>>[];
      Future<Map<String, dynamic>> fakeSysd(
        Map<String, Object?> req, {
        Duration timeout = const Duration(seconds: 5),
      }) async {
        final copy = Map<String, Object?>.from(req);
        sysdCalls.add(copy);
        final op = copy['op'] as String;
        if (op == 'vault_expose') {
          trace.add('sysd:vault_expose:${copy['directory']}');
          return {
            'result': 'vault_exposed',
            'mount_point': '/run/pyxis/vaults/${sameVolume.uuid}',
          };
        }
        if (op == 'vault_release') {
          trace.add('sysd:vault_release:${copy['uuid']}');
          return {'result': 'ok'};
        }
        trace.add('sysd:$op');
        return {'result': 'ok'};
      }

      final report = await app.recoverOsVault(
        source: sourceVault,
        targetVolume: sameVolume,
        targetName: 'Photos-recovered',
        sourcePassword: 'correct-horse-battery',
        destPassword: 'correct-horse-battery',
        sysd: fakeSysd,
      );

      expect(report, isNull);
      expect(app.error?.code, 'damaged');
      expect(app.screen, AppScreen.start);
      expect(app.osExposedUuid, isNull);
      expect(app.osVault, isNull);
      expect(app.vaultInfo, isNull);
      expect(backend.unlocked, isFalse);
      expect(backend.verifiedPassword, isNull);
      expect(backend.forgetVerifiedCalls, greaterThanOrEqualTo(1));

      expect(sysdCalls.map((c) => c['op']).toList(), [
        'vault_release',
        'vault_expose',
        'vault_release',
        'session_lock',
      ]);
      expect(trace, [
        'backend:lock',
        'sysd:vault_release:AAAA-1111',
        'sysd:vault_expose:Photos-recovered',
        'backend:recoverContainerIntoDir:/run/pyxis/mounts/AAAA-1111/Photos->/run/pyxis/vaults/AAAA-1111',
        'sysd:vault_release:AAAA-1111',
        'sysd:session_lock',
      ]);
    });

    test('failing second-stick recover releases both new and old exposures and locks session', () async {
      final trace = <String>[];
      final backend = _TracingRecoverBackend(trace, initialEntries: [sampleEntry])
        ..readOnly = true
        ..vaultWarning = _degradedWarning
        ..recoverIntoDirError = const FfiError(
          code: 'disk-full',
          message: 'Not enough space on the target stick.',
          hint: '',
          detail: '',
        );
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await app.pickExistingVault();
      expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
      app.osVault = sourceVault;
      app.osExposedUuid = sourceVault.uuid;
      trace.clear();

      Future<Map<String, dynamic>> fakeSysd(
        Map<String, Object?> req, {
        Duration timeout = const Duration(seconds: 5),
      }) async {
        final op = req['op'] as String;
        if (op == 'vault_expose') {
          trace.add('sysd:vault_expose:${req['device']}');
          return {
            'result': 'vault_exposed',
            'mount_point': '/run/pyxis/vaults/${secondVolume.uuid}',
          };
        }
        if (op == 'vault_release') {
          trace.add('sysd:vault_release:${req['uuid']}');
          return {'result': 'ok'};
        }
        trace.add('sysd:$op');
        return {'result': 'ok'};
      }

      final report = await app.recoverOsVault(
        source: sourceVault,
        targetVolume: secondVolume,
        targetName: 'Photos',
        sourcePassword: 'correct-horse-battery',
        destPassword: 'correct-horse-battery',
        sysd: fakeSysd,
      );

      expect(report, isNull);
      expect(app.error?.code, 'disk-full');
      expect(app.screen, AppScreen.start);
      expect(app.osExposedUuid, isNull);
      expect(trace, [
        'backend:lock',
        'sysd:vault_expose:/dev/sdb1',
        'backend:recoverContainerIntoDir:/run/pyxis/mounts/AAAA-1111/Photos->/run/pyxis/vaults/BBBB-2222',
        'sysd:vault_release:BBBB-2222',
        'sysd:vault_release:AAAA-1111',
        'sysd:session_lock',
      ]);
    });

    test('failing unlockVerified after recover releases exposure and locks session', () async {
      final trace = <String>[];
      final backend = _TracingRecoverBackend(trace, initialEntries: [sampleEntry])
        ..failUnlockVerified = true;
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      Future<Map<String, dynamic>> fakeSysd(
        Map<String, Object?> req, {
        Duration timeout = const Duration(seconds: 5),
      }) async {
        final op = req['op'] as String;
        if (op == 'vault_expose') {
          trace.add('sysd:vault_expose');
          return {
            'result': 'vault_exposed',
            'mount_point': '/run/pyxis/vaults/${secondVolume.uuid}',
          };
        }
        if (op == 'vault_release') {
          trace.add('sysd:vault_release:${req['uuid']}');
          return {'result': 'ok'};
        }
        trace.add('sysd:$op');
        return {'result': 'ok'};
      }

      final report = await app.recoverOsVault(
        source: sourceVault,
        targetVolume: secondVolume,
        targetName: 'Recovered',
        sourcePassword: 'correct-horse-battery',
        destPassword: 'correct-horse-battery',
        sysd: fakeSysd,
      );

      expect(report, isNull);
      expect(app.error?.code, 'vault-changed');
      expect(app.osExposedUuid, isNull);
      expect(backend.unlocked, isFalse);
      expect(backend.forgetVerifiedCalls, greaterThanOrEqualTo(1));
      expect(trace, [
        'sysd:session_unlock',
        'sysd:vault_expose',
        'backend:recoverContainerIntoDir:/run/pyxis/mounts/AAAA-1111/Photos->/run/pyxis/vaults/BBBB-2222',
        'backend:selectFolderPath:/run/pyxis/vaults/BBBB-2222',
        'backend:verifyPasswordReadonly',
        'backend:unlockVerified:/run/pyxis/vaults/BBBB-2222',
        'sysd:vault_release:BBBB-2222',
        'sysd:session_lock',
      ]);
    });

    test('invalid inputs fail before closing the open session or calling sysd', () async {
      final trace = <String>[];
      final backend = _TracingRecoverBackend(trace)
        ..readOnly = true
        ..vaultWarning = _degradedWarning;
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await app.pickExistingVault();
      expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
      app.osVault = sourceVault;
      app.osExposedUuid = sourceVault.uuid;
      trace.clear();

      var sysdCalled = false;
      Future<Map<String, dynamic>> fakeSysd(
        Map<String, Object?> req, {
        Duration timeout = const Duration(seconds: 5),
      }) async {
        sysdCalled = true;
        return {'result': 'ok'};
      }

      // 1. Path traversal folder name
      expect(
        await app.recoverOsVault(
          source: sourceVault,
          targetVolume: sameVolume,
          targetName: '../escape',
          sourcePassword: 'correct-horse-battery',
          destPassword: 'correct-horse-battery',
          sysd: fakeSysd,
        ),
        isNull,
      );
      expect(app.error?.code, 'invalid-input');

      // 2. Same folder name on same stick
      expect(
        await app.recoverOsVault(
          source: sourceVault,
          targetVolume: sameVolume,
          targetName: 'Photos',
          sourcePassword: 'correct-horse-battery',
          destPassword: 'correct-horse-battery',
          sysd: fakeSysd,
        ),
        isNull,
      );
      expect(app.error?.code, 'invalid-input');

      // 3. Read-only ext4 target
      expect(
        await app.recoverOsVault(
          source: sourceVault,
          targetVolume: readOnlyExt4Volume,
          targetName: 'Photos-recovered',
          sourcePassword: 'correct-horse-battery',
          destPassword: 'correct-horse-battery',
          sysd: fakeSysd,
        ),
        isNull,
      );
      expect(app.error?.code, 'invalid-input');

      // 4. Short destination password
      expect(
        await app.recoverOsVault(
          source: sourceVault,
          targetVolume: sameVolume,
          targetName: 'Photos-recovered',
          sourcePassword: 'correct-horse-battery',
          destPassword: 'short',
          sysd: fakeSysd,
        ),
        isNull,
      );
      expect(app.error?.code, 'invalid-input');

      expect(sysdCalled, isFalse);
      expect(trace, isEmpty);
      expect(app.screen, AppScreen.vault);
      expect(backend.unlocked, isTrue);
      expect(app.osExposedUuid, sourceVault.uuid);
    });
  });

  group('F8 UnlockScreen recover button visibility', () {
    testWidgets('hides "Check or recover damaged vault…" on pyxisOS and shows it elsewhere', (
      tester,
    ) async {
      // Non-pyxisOS (desktop): button is visible and invokes callback.
      debugOverridePyxisOs = false;
      final desktopBackend = FakePyxisBackend(platform: 'desktop');
      final desktopApp = PyxisAppController(desktopBackend);
      addTearDown(() async {
        desktopApp.dispose();
        await desktopBackend.shutdown();
      });
      await desktopApp.pickExistingVault();

      var recoverTapped = false;
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: UnlockScreen(
            controller: desktopApp,
            onOpenRecover: () => recoverTapped = true,
          ),
        ),
      );
      await tester.pumpAndSettle();

      final buttonFinder = find.text('Check or recover damaged vault…');
      expect(buttonFinder, findsOneWidget);
      await tester.tap(buttonFinder);
      await tester.pump();
      expect(recoverTapped, isTrue);

      // pyxisOS: button is hidden even if onOpenRecover is provided.
      debugOverridePyxisOs = true;
      final osBackend = FakePyxisBackend(platform: 'desktop');
      final osApp = PyxisAppController(osBackend);
      addTearDown(() async {
        osApp.dispose();
        await osBackend.shutdown();
      });
      await osApp.pickExistingVault();

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: UnlockScreen(
            controller: osApp,
            onOpenRecover: () {},
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(buttonFinder, findsNothing);
    });
  });

  group('F8 VaultShell degraded vault banner', () {
    const bannerText =
        'This vault stopped in the middle of saving and is read-only. '
        'Your files are safe to read.';

    testWidgets('shows plain degraded banner when readOnly with warning, with no recover button yet', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final backend = FakePyxisBackend(initialEntries: [sampleEntry])
        ..readOnly = true
        ..vaultWarning = _degradedWarning;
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
          home: VaultShell(app: app, browser: browser),
        ),
      );
      await tester.pumpAndSettle();

      final banner = find.byKey(const Key('degraded-vault-banner'));
      expect(banner, findsOneWidget);
      expect(find.text(bannerText), findsOneWidget);
      expect(
        find.descendant(
          of: banner,
          matching: find.bySubtype<ButtonStyleButton>(),
        ),
        findsNothing,
      );
    });

    testWidgets('does not show degraded banner for a healthy vault or read-only without warning', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      // 1. Healthy writable vault
      final healthyBackend = FakePyxisBackend(initialEntries: [sampleEntry]);
      final healthyApp = PyxisAppController(healthyBackend);
      final healthyBrowser = BrowserController(healthyApp);
      addTearDown(() async {
        healthyBrowser.dispose();
        healthyApp.dispose();
        await healthyBackend.shutdown();
      });

      await healthyApp.pickExistingVault();
      expect(await healthyApp.unlockWithPassword('correct-horse-battery'), isTrue);

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: VaultShell(app: healthyApp, browser: healthyBrowser),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('degraded-vault-banner')), findsNothing);
      expect(find.text(bannerText), findsNothing);

      // 2. Read-only vault with no warning
      final roBackend = FakePyxisBackend(initialEntries: [sampleEntry])
        ..readOnly = true
        ..vaultWarning = null;
      final roApp = PyxisAppController(roBackend);
      final roBrowser = BrowserController(roApp);
      addTearDown(() async {
        roBrowser.dispose();
        roApp.dispose();
        await roBackend.shutdown();
      });

      await roApp.pickExistingVault();
      expect(await roApp.unlockWithPassword('correct-horse-battery'), isTrue);

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: VaultShell(app: roApp, browser: roBrowser),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('degraded-vault-banner')), findsNothing);
      expect(find.text(bannerText), findsNothing);
    });
  });
}
