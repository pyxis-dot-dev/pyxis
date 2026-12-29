import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/auth_screens.dart';
import 'package:pyxis/features/auth/idle_controller.dart';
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
        'backend:selectFolderPath:/run/pyxis/mounts/AAAA-1111/Photos',
        'backend:verifyPasswordReadonly',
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

    test('second-stick recovery from open degraded vault releases source, remounts it read-only, then exposes target', () async {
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
        if (op == 'vault_release') {
          trace.add('sysd:vault_release:${copy['uuid']}');
          return {'result': 'ok'};
        }
        if (op == 'device_mount') {
          trace.add('sysd:device_mount:${copy['device']}');
          return {
            'result': 'mounted',
            'device': copy['device'],
            'uuid': sourceVault.uuid,
            'mount_point': '/run/pyxis/mounts/${sourceVault.uuid}',
            'filesystem': sourceVault.filesystem,
          };
        }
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
        'backend:selectFolderPath:/run/pyxis/mounts/AAAA-1111/Photos',
        'backend:verifyPasswordReadonly',
        'backend:lock',
        'sysd:vault_release:AAAA-1111',
        'sysd:device_mount:/dev/sda1',
        'sysd:vault_expose:/dev/sdb1:Photos:create=true',
        'backend:recoverContainerIntoDir:/run/pyxis/mounts/AAAA-1111/Photos->/run/pyxis/vaults/BBBB-2222',
        'backend:selectFolderPath:/run/pyxis/vaults/BBBB-2222',
        'backend:verifyPasswordReadonly',
        'backend:unlockVerified:/run/pyxis/vaults/BBBB-2222',
      ]);
      expect(sysdCalls.map((c) => c['op']).toList(), [
        'vault_release',
        'device_mount',
        'vault_expose',
      ]);
      expect(sysdCalls[0]['uuid'], sourceVault.uuid);
      expect(sysdCalls[1]['device'], sourceVault.device);
      expect(sysdCalls[2]['device'], secondVolume.device);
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
            'uuid': secondVolume.uuid,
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
        'backend:selectFolderPath:/run/pyxis/mounts/AAAA-1111/Photos',
        'backend:verifyPasswordReadonly',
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
            'uuid': sameVolume.uuid,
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
        'backend:selectFolderPath:/run/pyxis/mounts/AAAA-1111/Photos',
        'backend:verifyPasswordReadonly',
        'backend:lock',
        'sysd:vault_release:AAAA-1111',
        'sysd:vault_expose:Photos-recovered',
        'backend:recoverContainerIntoDir:/run/pyxis/mounts/AAAA-1111/Photos->/run/pyxis/vaults/AAAA-1111',
        'sysd:vault_release:AAAA-1111',
        'sysd:session_lock',
      ]);
    });

    test('failing second-stick recover releases target exposure and locks session', () async {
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
      app.osVolumes = const [sameVolume, secondVolume];
      trace.clear();

      Future<Map<String, dynamic>> fakeSysd(
        Map<String, Object?> req, {
        Duration timeout = const Duration(seconds: 5),
      }) async {
        final op = req['op'] as String;
        if (op == 'device_mount') {
          trace.add('sysd:device_mount:${req['device']}');
          return {
            'result': 'mounted',
            'device': req['device'],
            'uuid': sourceVault.uuid,
            'mount_point': '/run/pyxis/mounts/${sourceVault.uuid}',
            'filesystem': sourceVault.filesystem,
          };
        }
        if (op == 'vault_expose') {
          trace.add('sysd:vault_expose:${req['device']}');
          return {
            'result': 'vault_exposed',
            'uuid': secondVolume.uuid,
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
      expect(app.osVolumes, isEmpty);
      expect(app.pendingFolder, isNull);
      expect(app.autoLock.snapshot.phase, IdlePhase.off);
      expect(trace, [
        'backend:selectFolderPath:/run/pyxis/mounts/AAAA-1111/Photos',
        'backend:verifyPasswordReadonly',
        'backend:lock',
        'sysd:vault_release:AAAA-1111',
        'sysd:device_mount:/dev/sda1',
        'sysd:vault_expose:/dev/sdb1',
        'backend:recoverContainerIntoDir:/run/pyxis/mounts/AAAA-1111/Photos->/run/pyxis/vaults/BBBB-2222',
        'sysd:vault_release:BBBB-2222',
        'sysd:session_lock',
      ]);
    });

    test('failed source vault_release in Option B is not swallowed: aborts before device_mount/vault_expose and calls session_lock', () async {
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
      app.osVolumes = const [sameVolume, secondVolume];
      trace.clear();

      Future<Map<String, dynamic>> fakeSysd(
        Map<String, Object?> req, {
        Duration timeout = const Duration(seconds: 5),
      }) async {
        final op = req['op'] as String;
        trace.add('sysd:$op:${req['uuid'] ?? req['device'] ?? ''}');
        if (op == 'vault_release') {
          throw const SysdError('io', 'Could not end vault exposure.');
        }
        return {'result': 'ok'};
      }

      final report = await app.recoverOsVault(
        source: sourceVault,
        targetVolume: secondVolume,
        targetName: 'Photos recovered',
        sourcePassword: 'correct-horse-battery',
        destPassword: 'correct-horse-battery',
        sysd: fakeSysd,
      );

      expect(report, isNull);
      expect(app.error?.message, 'Could not end vault exposure.');
      expect(app.screen, AppScreen.start);
      expect(app.osExposedUuid, isNull);
      expect(app.osVolumes, isEmpty);
      expect(app.pendingFolder, isNull);
      expect(app.autoLock.snapshot.phase, IdlePhase.off);
      expect(backend.recoverIntoDirCalls, 0);
      expect(trace, [
        'backend:selectFolderPath:/run/pyxis/mounts/AAAA-1111/Photos',
        'backend:verifyPasswordReadonly',
        'backend:lock',
        'sysd:vault_release:AAAA-1111',
        'sysd:session_lock:',
      ]);
    });

    test('failed or mismatched source device_mount in Option B aborts before vault_expose and calls session_lock', () async {
      // 1. device_mount error reply
      final trace1 = <String>[];
      final backend1 = _TracingRecoverBackend(trace1, initialEntries: [sampleEntry])
        ..readOnly = true
        ..vaultWarning = _degradedWarning;
      final app1 = PyxisAppController(backend1);
      addTearDown(() async {
        app1.dispose();
        await backend1.shutdown();
      });
      await app1.pickExistingVault();
      expect(await app1.unlockWithPassword('correct-horse-battery'), isTrue);
      app1.osVault = sourceVault;
      app1.osExposedUuid = sourceVault.uuid;
      trace1.clear();

      final report1 = await app1.recoverOsVault(
        source: sourceVault,
        targetVolume: secondVolume,
        targetName: 'Photos recovered',
        sourcePassword: 'correct-horse-battery',
        destPassword: 'correct-horse-battery',
        sysd: (req, {timeout = const Duration(seconds: 5)}) async {
          final op = req['op'] as String;
          trace1.add('sysd:$op');
          if (op == 'device_mount') {
            throw const SysdError('io', 'Source stick could not be mounted.');
          }
          return {'result': 'ok'};
        },
      );
      expect(report1, isNull);
      expect(app1.error?.message, 'Source stick could not be mounted.');
      expect(app1.screen, AppScreen.start);
      expect(trace1, [
        'backend:selectFolderPath:/run/pyxis/mounts/AAAA-1111/Photos',
        'backend:verifyPasswordReadonly',
        'backend:lock',
        'sysd:vault_release',
        'sysd:device_mount',
        'sysd:session_lock',
      ]);

      // 2. device_mount returning mismatched UUID
      final trace2 = <String>[];
      final backend2 = _TracingRecoverBackend(trace2, initialEntries: [sampleEntry])
        ..readOnly = true
        ..vaultWarning = _degradedWarning;
      final app2 = PyxisAppController(backend2);
      addTearDown(() async {
        app2.dispose();
        await backend2.shutdown();
      });
      await app2.pickExistingVault();
      expect(await app2.unlockWithPassword('correct-horse-battery'), isTrue);
      app2.osVault = sourceVault;
      app2.osExposedUuid = sourceVault.uuid;
      trace2.clear();

      final report2 = await app2.recoverOsVault(
        source: sourceVault,
        targetVolume: secondVolume,
        targetName: 'Photos recovered',
        sourcePassword: 'correct-horse-battery',
        destPassword: 'correct-horse-battery',
        sysd: (req, {timeout = const Duration(seconds: 5)}) async {
          final op = req['op'] as String;
          trace2.add('sysd:$op');
          if (op == 'device_mount') {
            return {
              'result': 'mounted',
              'device': req['device'],
              'uuid': 'WRONG-UUID',
              'mount_point': '/run/pyxis/mounts/WRONG-UUID',
              'filesystem': 'vfat',
            };
          }
          return {'result': 'ok'};
        },
      );
      expect(report2, isNull);
      expect(app2.error?.code, 'vault-changed');
      expect(app2.screen, AppScreen.start);
      expect(trace2, [
        'backend:selectFolderPath:/run/pyxis/mounts/AAAA-1111/Photos',
        'backend:verifyPasswordReadonly',
        'backend:lock',
        'sysd:vault_release',
        'sysd:device_mount',
        'sysd:session_lock',
      ]);
    });

    test('wrong sourcePassword reaches no sysd op and leaves the open degraded vault intact', () async {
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
      app.osVolumes = const [sameVolume, secondVolume];
      final origPending = app.pendingFolder;
      trace.clear();

      var sysdCalled = false;
      final report = await app.recoverOsVault(
        source: sourceVault,
        targetVolume: secondVolume,
        targetName: 'Photos recovered',
        sourcePassword: 'wrong-password-here',
        destPassword: 'wrong-password-here',
        sysd: (req, {timeout = const Duration(seconds: 5)}) async {
          sysdCalled = true;
          return {'result': 'ok'};
        },
      );

      expect(report, isNull);
      expect(app.error?.code, 'wrong-password');
      expect(sysdCalled, isFalse);
      expect(backend.lockCalls, 0);
      expect(backend.unlocked, isTrue);
      expect(backend.verifiedPassword, isNull);
      expect(app.screen, AppScreen.vault);
      expect(app.vaultInfo?.readOnly, isTrue);
      expect(app.osVault, sourceVault);
      expect(app.osExposedUuid, sourceVault.uuid);
      expect(app.osVolumes, const [sameVolume, secondVolume]);
      expect(app.pendingFolder, origPending);
      expect(app.autoLock.snapshot.phase, isNot(IdlePhase.off));
      expect(trace, [
        'backend:selectFolderPath:/run/pyxis/mounts/AAAA-1111/Photos',
        'backend:verifyPasswordReadonly',
      ]);
    });

    test('timed-out session_unlock still attempts session_lock and clears autoLock, pendingFolder, and osVolumes', () async {
      final trace = <String>[];
      final backend = _TracingRecoverBackend(trace, initialEntries: [sampleEntry]);
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await app.pickExistingVault();
      app.osVolumes = const [sameVolume, secondVolume];
      app.autoLock.setUnlocked(true);
      trace.clear();

      final report = await app.recoverOsVault(
        source: sourceVault,
        targetVolume: secondVolume,
        targetName: 'Recovered',
        sourcePassword: 'correct-horse-battery',
        destPassword: 'correct-horse-battery',
        sysd: (req, {timeout = const Duration(seconds: 5)}) async {
          final op = req['op'] as String;
          trace.add('sysd:$op');
          if (op == 'session_unlock') {
            throw const SysdError('timeout', 'Timed out waiting for pyxisOS.');
          }
          return {'result': 'ok'};
        },
      );

      expect(report, isNull);
      expect(app.error?.message, 'Timed out waiting for pyxisOS.');
      expect(app.autoLock.snapshot.phase, IdlePhase.off);
      expect(app.pendingFolder, isNull);
      expect(app.osVolumes, isEmpty);
      expect(trace, [
        'backend:selectFolderPath:/run/pyxis/mounts/AAAA-1111/Photos',
        'backend:verifyPasswordReadonly',
        'sysd:session_unlock',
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
            'uuid': secondVolume.uuid,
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
        'backend:selectFolderPath:/run/pyxis/mounts/AAAA-1111/Photos',
        'backend:verifyPasswordReadonly',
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

    test('vault_expose returning a mismatched UUID releases the exposed UUID without touching disk', () async {
      final root = Directory.systemTemp.createTempSync('pyxis-f8-mismatch-');
      addTearDown(() {
        if (root.existsSync()) root.deleteSync(recursive: true);
      });
      final srcDir = Directory('${root.path}/src')..createSync();
      final srcHeader = File('${srcDir.path}/vault.pxh')
        ..writeAsBytesSync(const [0x50, 0x59, 0x58, 0x48, 1, 2, 3, 4]);
      final wrongDir = Directory('${root.path}/ZZZZ-9999')..createSync();
      final wrongFile = File('${wrongDir.path}/vault.pxh')
        ..writeAsStringSync('keep-me');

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

      Future<Map<String, dynamic>> fakeSysd(
        Map<String, Object?> req, {
        Duration timeout = const Duration(seconds: 5),
      }) async {
        final op = req['op'] as String;
        if (op == 'device_mount') {
          trace.add('sysd:device_mount:${req['device']}');
          return {
            'result': 'mounted',
            'device': req['device'],
            'uuid': sourceVault.uuid,
            'mount_point': '/run/pyxis/mounts/${sourceVault.uuid}',
            'filesystem': sourceVault.filesystem,
          };
        }
        if (op == 'vault_expose') {
          trace.add('sysd:vault_expose:${req['device']}');
          return {
            'result': 'vault_exposed',
            'uuid': 'ZZZZ-9999',
            'mount_point': wrongDir.path,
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
        targetName: 'Photos recovered',
        sourcePassword: 'correct-horse-battery',
        destPassword: 'correct-horse-battery',
        sourcePathOverride: srcDir.path,
        vaultRootOverride: root.path,
        sysd: fakeSysd,
      );

      expect(report, isNull);
      expect(app.error?.code, 'vault-changed');
      expect(app.osExposedUuid, isNull);
      expect(backend.recoverIntoDirCalls, 0);
      // Pre-existing files in the unexpected mount point and source stay intact.
      expect(wrongFile.readAsStringSync(), 'keep-me');
      expect(srcHeader.readAsBytesSync(), const [0x50, 0x59, 0x58, 0x48, 1, 2, 3, 4]);
      expect(trace, [
        'backend:selectFolderPath:${srcDir.path}',
        'backend:verifyPasswordReadonly',
        'backend:lock',
        'sysd:vault_release:AAAA-1111',
        'sysd:device_mount:/dev/sda1',
        'sysd:vault_expose:/dev/sdb1',
        'sysd:vault_release:ZZZZ-9999',
        'sysd:session_lock',
      ]);
    });

    test('failure after copy cleans up created target files before vault_release and leaves source untouched', () async {
      final root = Directory.systemTemp.createTempSync('pyxis-f8-cleanup-');
      addTearDown(() {
        if (root.existsSync()) root.deleteSync(recursive: true);
      });
      final srcDir = Directory('${root.path}/src')..createSync();
      final srcHeaderBytes = const [0x50, 0x59, 0x58, 0x48, 9, 8, 7, 6];
      final srcContainerBytes = const [1, 2, 3, 4, 5, 6, 7, 8];
      File('${srcDir.path}/vault.pxh').writeAsBytesSync(srcHeaderBytes);
      File('${srcDir.path}/vault.pxc').writeAsBytesSync(srcContainerBytes);
      final targetDir = Directory('${root.path}/${secondVolume.uuid}')
        ..createSync();

      final trace = <String>[];
      final backend = _TracingRecoverBackend(trace, initialEntries: [sampleEntry])
        ..readOnly = true
        ..vaultWarning = _degradedWarning
        ..failUnlockVerified = true;
      backend.onRecoverContainerIntoDir = ({
        required String source,
        required String dest,
        required bool includePartial,
      }) async {
        // Simulate salvage writing vault files into the exposed target folder.
        File('$dest/vault.pxh').writeAsBytesSync(const [0x50, 0x59, 0x58, 0x48]);
        File('$dest/vault.pxc').writeAsBytesSync(const [0, 1, 2, 3]);
        File('$dest/.pyxis.lock').writeAsBytesSync(const []);
        return FfiSalvageView(
          dest: dest,
          usedOlderGeneration: true,
          generation: BigInt.from(2),
          recovered: const [],
          partialRecovered: const [],
          lost: const [],
          partialSkipped: const [],
          droppedKeyfile: false,
        );
      };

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

      var targetEmptyAtRelease = false;
      Future<Map<String, dynamic>> fakeSysd(
        Map<String, Object?> req, {
        Duration timeout = const Duration(seconds: 5),
      }) async {
        final op = req['op'] as String;
        if (op == 'device_mount') {
          trace.add('sysd:device_mount:${req['device']}');
          return {
            'result': 'mounted',
            'device': req['device'],
            'uuid': sourceVault.uuid,
            'mount_point': '/run/pyxis/mounts/${sourceVault.uuid}',
            'filesystem': sourceVault.filesystem,
          };
        }
        if (op == 'vault_expose') {
          trace.add('sysd:vault_expose:${req['device']}');
          return {
            'result': 'vault_exposed',
            'uuid': secondVolume.uuid,
            'mount_point': targetDir.path,
          };
        }
        if (op == 'vault_release') {
          if (req['uuid'] == secondVolume.uuid) {
            targetEmptyAtRelease = targetDir.listSync().isEmpty;
          }
          trace.add('sysd:vault_release:${req['uuid']}');
          return {'result': 'ok'};
        }
        trace.add('sysd:$op');
        return {'result': 'ok'};
      }

      final report = await app.recoverOsVault(
        source: sourceVault,
        targetVolume: secondVolume,
        targetName: 'Photos recovered',
        sourcePassword: 'correct-horse-battery',
        destPassword: 'correct-horse-battery',
        sourcePathOverride: srcDir.path,
        vaultRootOverride: root.path,
        sysd: fakeSysd,
      );

      expect(report, isNull);
      expect(app.error?.code, 'vault-changed');
      expect(targetEmptyAtRelease, isTrue);
      expect(targetDir.listSync(), isEmpty);
      expect(File('${srcDir.path}/vault.pxh').readAsBytesSync(), srcHeaderBytes);
      expect(
        File('${srcDir.path}/vault.pxc').readAsBytesSync(),
        srcContainerBytes,
      );
      expect(srcDir.listSync().length, 2);
      expect(trace, [
        'backend:selectFolderPath:${srcDir.path}',
        'backend:verifyPasswordReadonly',
        'backend:lock',
        'sysd:vault_release:AAAA-1111',
        'sysd:device_mount:/dev/sda1',
        'sysd:vault_expose:/dev/sdb1',
        'backend:recoverContainerIntoDir:${srcDir.path}->${targetDir.path}',
        'backend:selectFolderPath:${targetDir.path}',
        'backend:verifyPasswordReadonly',
        'backend:unlockVerified:${targetDir.path}',
        'sysd:vault_release:BBBB-2222',
        'sysd:session_lock',
      ]);
    });

    test('any failure inside recoverContainerIntoDir does not delete pre-existing target files', () async {
      for (final errCode in ['already-exists', 'invalid-input', 'disk-full']) {
        final root = Directory.systemTemp.createTempSync('pyxis-f8-preexisting-');
        addTearDown(() {
          if (root.existsSync()) root.deleteSync(recursive: true);
        });
        final targetDir = Directory('${root.path}/${secondVolume.uuid}')
          ..createSync();
        final existing = File('${targetDir.path}/vault.pxh')
          ..writeAsStringSync('do-not-delete');

        final trace = <String>[];
        final backend = _TracingRecoverBackend(trace, initialEntries: [sampleEntry])
          ..recoverIntoDirError = FfiError(
            code: errCode,
            message: 'Simulated failure ($errCode).',
            hint: '',
            detail: '',
          );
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
            trace.add('sysd:vault_expose:${req['device']}');
            return {
              'result': 'vault_exposed',
              'uuid': secondVolume.uuid,
              'mount_point': targetDir.path,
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
          targetName: 'Photos recovered',
          sourcePassword: 'correct-horse-battery',
          destPassword: 'correct-horse-battery',
          vaultRootOverride: root.path,
          sysd: fakeSysd,
        );

        expect(report, isNull);
        expect(app.error?.code, errCode);
        expect(existing.readAsStringSync(), 'do-not-delete');
        expect(trace, [
          'backend:selectFolderPath:/run/pyxis/mounts/AAAA-1111/Photos',
          'backend:verifyPasswordReadonly',
          'sysd:session_unlock',
          'sysd:vault_expose:/dev/sdb1',
          'backend:recoverContainerIntoDir:/run/pyxis/mounts/AAAA-1111/Photos->${targetDir.path}',
          'sysd:vault_release:BBBB-2222',
          'sysd:session_lock',
        ]);
      }
    });

    test('listMountedVolumes parses mountinfo, skips stale empty dirs and disallowed fstypes, and requires regular vault.pxh + vault.pxc', () async {
      final root = Directory.systemTemp.createTempSync('pyxis-f8-mounts-');
      addTearDown(() {
        if (root.existsSync()) root.deleteSync(recursive: true);
      });
      // Use a space in mountRoot to exercise mountinfo \040 octal unescaping.
      final mountRoot = Directory('${root.path}/mount root')..createSync();
      final escapedRoot = mountRoot.path.replaceAll(' ', r'\040');

      final volAGood = Directory('${mountRoot.path}/AAAA-1111/Photos')
        ..createSync(recursive: true);
      File('${volAGood.path}/vault.pxh')
          .writeAsBytesSync(const [0x50, 0x59, 0x58, 0x48]);
      File('${volAGood.path}/vault.pxc').writeAsBytesSync(const [1, 2, 3, 4]);
      Directory('${volAGood.path}/pyxisos-phrase').createSync();

      // Missing vault.pxc -> must NOT be listed as a vault folder.
      final volAMissingPxc = Directory('${mountRoot.path}/AAAA-1111/HeaderOnly')
        ..createSync(recursive: true);
      File('${volAMissingPxc.path}/vault.pxh')
          .writeAsBytesSync(const [0x50, 0x59, 0x58, 0x48]);

      // Symlinked vault.pxc -> must NOT be listed as a vault folder.
      final volASymPxc = Directory('${mountRoot.path}/AAAA-1111/SymContainer')
        ..createSync(recursive: true);
      File('${volASymPxc.path}/vault.pxh')
          .writeAsBytesSync(const [0x50, 0x59, 0x58, 0x48]);
      Link('${volASymPxc.path}/vault.pxc')
          .createSync('${volAGood.path}/vault.pxc');

      // For a synced folder -> listed, but not as a vault pyxisOS can open.
      final volASynced = Directory('${mountRoot.path}/AAAA-1111/Synced/packs')
        ..createSync(recursive: true);
      File('${volASynced.parent.path}/vault.pxh')
          .writeAsBytesSync(const [0x50, 0x59, 0x58, 0x48]);

      Directory('${mountRoot.path}/BBBB-2222').createSync();
      Directory('${mountRoot.path}/CCCC-3333').createSync();
      // Stale empty directory left after release/panic lock (no mountinfo entry).
      Directory('${mountRoot.path}/STALE-DIR').createSync();
      // Disallowed filesystem mount (tmpfs).
      Directory('${mountRoot.path}/TMPFS-VOL').createSync();

      final mountinfoFile = File('${root.path}/mountinfo')
        ..writeAsStringSync([
          '100 20 8:1 / $escapedRoot/AAAA-1111 ro,nosuid,nodev,noexec shared:1 - vfat /dev/sda1 ro',
          '101 20 8:17 / $escapedRoot/BBBB-2222 ro,nosuid,nodev,noexec - exfat /dev/sdb1 ro',
          '102 20 8:33 / $escapedRoot/CCCC-3333 ro,nosuid,nodev,noexec - ext4 /dev/sdc1 ro,norecovery',
          '103 20 0:42 / $escapedRoot/TMPFS-VOL ro,nosuid,nodev,noexec - tmpfs tmpfs ro',
        ].join('\n'));

      final ops = <String>[];
      final volumes = await listMountedVolumes(
        mountRoot: mountRoot.path,
        mountinfoPath: mountinfoFile.path,
        call: (req, {timeout = const Duration(seconds: 5)}) async {
          ops.add(req['op'] as String);
          return {
            'result': 'devices',
            'devices': [
              {'device': '/dev/sda1', 'uuid': 'AAAA-1111', 'filesystem': 'vfat'},
              {'device': '/dev/sdb1', 'uuid': 'BBBB-2222', 'filesystem': 'exfat'},
              {'device': '/dev/sdc1', 'uuid': 'CCCC-3333', 'filesystem': 'ext4'},
              {'device': '/dev/sdd1', 'uuid': 'STALE-DIR', 'filesystem': 'vfat'},
              {'device': '/dev/sde1', 'uuid': 'TMPFS-VOL', 'filesystem': 'tmpfs'},
              {'device': '/dev/sdf1', 'uuid': 'NOT-MOUNTED', 'filesystem': 'vfat'},
              {'device': '/dev/sdg1', 'uuid': '../escape', 'filesystem': 'vfat'},
            ],
          };
        },
      );

      expect(ops, ['devices_list']);
      expect(volumes.map((v) => v.uuid).toList(), [
        'AAAA-1111',
        'BBBB-2222',
        'CCCC-3333',
      ]);
      expect(volumes[0].writable, isTrue);
      expect(volumes[0].vaults.map((v) => v.directory).toList(), ['Photos']);
      expect(volumes[0].vaults.single.hasPhraseFiles, isTrue);
      expect(volumes[0].syncedVaults, ['Synced']);
      expect(volumes[0].folderNames, ['Photos', 'Synced']);
      expect(volumes[1].writable, isTrue);
      expect(volumes[1].vaults, isEmpty);
      expect(volumes[2].writable, isFalse);
      expect(volumes[2].filesystem, 'ext4');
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
