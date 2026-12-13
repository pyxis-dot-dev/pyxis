import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/pyxis_os_import_screen.dart';
import 'package:pyxis/platform/pyxis_os.dart';
import 'package:pyxis/platform/pyxis_os_import.dart';
import 'package:pyxis/platform/pyxis_os_sticks.dart';

import 'fake_backend.dart';

Uint8List _fakeHeader([int tagByte = 0x42]) =>
    Uint8List.fromList([0x50, 0x59, 0x58, 0x48, 0x00, 0x01, tagByte, 0x99]);

Uint8List _fakeContainer([int size = 1024]) =>
    Uint8List.fromList(List<int>.generate(size, (i) => (i * 31 + 7) & 0xFF));

void _populateSourceVault(
  Directory dir, {
  Uint8List? header,
  Uint8List? container,
  bool addExtras = true,
}) {
  File('${dir.path}/vault.pxh').writeAsBytesSync(header ?? _fakeHeader());
  File('${dir.path}/vault.pxc').writeAsBytesSync(container ?? _fakeContainer());
  if (addExtras) {
    File('${dir.path}/.pyxis.lock').writeAsBytesSync(const []);
    final phraseDir = Directory('${dir.path}/pyxisos-phrase')..createSync();
    File('${phraseDir.path}/0123456789abcdef.cred')
        .writeAsStringSync('c2VhbGVk');
    File('${dir.path}/notes.txt').writeAsStringSync('ignore me');
    final extraDir = Directory('${dir.path}/subdir')..createSync();
    File('${extraDir.path}/extra.bin').writeAsBytesSync([1, 2, 3]);
    Link('${dir.path}/stray-link').createSync('/etc/hostname');
  }
}

class _RejectingUnlockVerifiedBackend extends FakePyxisBackend {
  _RejectingUnlockVerifiedBackend({this.writeLockFile = true});

  final bool writeLockFile;
  int forgetVerifiedCalls = 0;

  @override
  Future<void> unlockVerified(String writablePath) async {
    if (writeLockFile) {
      File('$writablePath/.pyxis.lock').writeAsBytesSync(const []);
    }
    throw const FfiError(
      code: 'vault-changed',
      message: 'The vault changed while it was being opened. Unlock it again.',
      hint: '',
      detail: '',
    );
  }

  @override
  void forgetVerified() {
    forgetVerifiedCalls++;
    super.forgetVerified();
  }
}

class _FailingEnterVaultBackend extends FakePyxisBackend {
  @override
  Future<void> unlockVerified(String writablePath) async {
    File('$writablePath/.pyxis.lock').writeAsBytesSync(const []);
    await super.unlockVerified(writablePath);
  }

  @override
  Future<FfiVaultInfo> vaultInfo() async {
    throw const FfiError(
      code: 'damaged',
      message: 'Could not read the imported vault.',
      hint: '',
      detail: '',
    );
  }
}

void main() {
  tearDown(() {
    debugOverridePyxisOs = null;
  });

  group('F7 validation: directory names & removable targets', () {
    test('isValidVaultDirectoryName matches pyxis-sysd Vault Law 11 rules', () {
      expect(isValidVaultDirectoryName('Photos'), isTrue);
      expect(isValidVaultDirectoryName('My Vault'), isTrue);
      expect(isValidVaultDirectoryName('Tresor-2026_ü'), isTrue);
      expect(isValidVaultDirectoryName('a' * 255), isTrue);

      for (final bad in [
        '',
        '.',
        '..',
        'a/b',
        r'a\b',
        'a\u0000b',
        'a\nb',
        'a\rb',
        'a\tb',
        'a\u007fb',
        'a\u202eb',
        'a\u200bb',
        'a\ufeffb',
        'a\u061cb',
        'a\u2066b',
        'a' * 256,
        'ü' * 128, // 256 UTF-8 bytes
      ]) {
        expect(isValidVaultDirectoryName(bad), isFalse, reason: 'bad=$bad');
      }
    });

    test('writableImportTargets offers only other writable vfat/exfat removable volumes', () {
      const sourceVfat = PyxisOsVault(
        device: '/dev/sda1',
        uuid: 'AAAA-1111',
        directory: 'Photos',
        filesystem: 'vfat',
      );
      const sourceExt4 = PyxisOsVault(
        device: '/dev/sdc1',
        uuid: 'CCCC-3333',
        directory: 'Archive',
        filesystem: 'ext4',
      );
      const volA = PyxisOsVolume(
        device: '/dev/sda1',
        uuid: 'AAAA-1111',
        filesystem: 'vfat',
        vaults: [sourceVfat],
      );
      const volB = PyxisOsVolume(
        device: '/dev/sdb1',
        uuid: 'BBBB-2222',
        filesystem: 'exfat',
        vaults: [],
      );
      const volC = PyxisOsVolume(
        device: '/dev/sdc1',
        uuid: 'CCCC-3333',
        filesystem: 'ext4',
        vaults: [sourceExt4],
      );

      // Only A mounted -> no target.
      expect(writableImportTargets(sourceVfat, const [volA]), isEmpty);
      // A + ext4 C mounted -> ext4 is not writable -> no target.
      expect(writableImportTargets(sourceVfat, const [volA, volC]), isEmpty);
      // A + exfat B + ext4 C -> only B offered for A.
      expect(
        writableImportTargets(sourceVfat, const [volA, volB, volC])
            .map((v) => v.uuid)
            .toList(),
        ['BBBB-2222'],
      );
      // Read-only ext4 source C can import to both vfat A and exfat B.
      expect(
        writableImportTargets(sourceExt4, const [volA, volB, volC])
            .map((v) => v.uuid)
            .toList(),
        ['AAAA-1111', 'BBBB-2222'],
      );
    });
  });

  group('F7 copyVaultCiphertext helper (temp dirs)', () {
    late Directory root;
    late Directory srcDir;
    late Directory dstDir;

    setUp(() {
      root = Directory.systemTemp.createTempSync('pyxis-f7-test-');
      srcDir = Directory('${root.path}/src')..createSync();
      dstDir = Directory('${root.path}/dst')..createSync();
    });

    tearDown(() {
      if (root.existsSync()) {
        root.deleteSync(recursive: true);
      }
    });

    test('copies ONLY vault.pxh and vault.pxc and ignores all extra files/dirs', () async {
      final header = _fakeHeader(0x77);
      final container = _fakeContainer(600 * 1024 + 13); // > 2 chunks
      _populateSourceVault(
        srcDir,
        header: header,
        container: container,
        addExtras: true,
      );

      final progressSteps = <(int, int)>[];
      final result = await copyVaultCiphertext(
        sourceDir: srcDir.path,
        destDir: dstDir.path,
        expectedHeader: header,
        onProgress: (done, total) => progressSteps.add((done, total)),
      );

      expect(result.headerBytes, header.length);
      expect(result.containerBytes, container.length);
      expect(progressSteps, isNotEmpty);
      expect(progressSteps.last.$1, header.length + container.length);
      expect(progressSteps.last.$2, header.length + container.length);

      final destNames = dstDir
          .listSync(followLinks: false)
          .map((e) => e.path.split(Platform.pathSeparator).last)
          .toSet();
      expect(destNames, {'vault.pxh', 'vault.pxc'});
      expect(File('${dstDir.path}/vault.pxh').readAsBytesSync(), header);
      expect(File('${dstDir.path}/vault.pxc').readAsBytesSync(), container);
      expect(File('${dstDir.path}/.pyxis.lock').existsSync(), isFalse);
      expect(Directory('${dstDir.path}/pyxisos-phrase').existsSync(), isFalse);
    });

    test('refuses symlink for vault.pxh, vault.pxc, sourceDir, or destDir', () async {
      final realHeader = File('${root.path}/real.pxh')
        ..writeAsBytesSync(_fakeHeader());
      final realContainer = File('${root.path}/real.pxc')
        ..writeAsBytesSync(_fakeContainer());

      // 1. Symlink vault.pxh
      Link('${srcDir.path}/vault.pxh').createSync(realHeader.path);
      File('${srcDir.path}/vault.pxc').writeAsBytesSync(_fakeContainer());
      await expectLater(
        copyVaultCiphertext(sourceDir: srcDir.path, destDir: dstDir.path),
        throwsA(isA<PyxisOsImportError>()),
      );
      expect(dstDir.listSync(followLinks: false), isEmpty);

      // 2. Symlink vault.pxc
      Link('${srcDir.path}/vault.pxh').deleteSync();
      File('${srcDir.path}/vault.pxh').writeAsBytesSync(_fakeHeader());
      File('${srcDir.path}/vault.pxc').deleteSync();
      Link('${srcDir.path}/vault.pxc').createSync(realContainer.path);
      await expectLater(
        copyVaultCiphertext(sourceDir: srcDir.path, destDir: dstDir.path),
        throwsA(isA<PyxisOsImportError>()),
      );
      expect(dstDir.listSync(followLinks: false), isEmpty);

      // 3. Symlink sourceDir
      final realSrc = Directory('${root.path}/real-src')..createSync();
      _populateSourceVault(realSrc, addExtras: false);
      final linkSrc = Link('${root.path}/link-src')..createSync(realSrc.path);
      await expectLater(
        copyVaultCiphertext(sourceDir: linkSrc.path, destDir: dstDir.path),
        throwsA(isA<PyxisOsImportError>()),
      );
      expect(dstDir.listSync(followLinks: false), isEmpty);

      // 4. Symlink destDir
      final linkDst = Link('${root.path}/link-dst')..createSync(dstDir.path);
      await expectLater(
        copyVaultCiphertext(sourceDir: realSrc.path, destDir: linkDst.path),
        throwsA(isA<PyxisOsImportError>()),
      );
      expect(dstDir.listSync(followLinks: false), isEmpty);
    });

    test('refuses non-regular vault files, missing files, bad magic, and non-empty destDir', () async {
      // Directory in place of vault.pxc
      File('${srcDir.path}/vault.pxh').writeAsBytesSync(_fakeHeader());
      Directory('${srcDir.path}/vault.pxc').createSync();
      await expectLater(
        copyVaultCiphertext(sourceDir: srcDir.path, destDir: dstDir.path),
        throwsA(isA<PyxisOsImportError>()),
      );
      expect(dstDir.listSync(followLinks: false), isEmpty);

      // Bad header magic
      Directory('${srcDir.path}/vault.pxc').deleteSync();
      File('${srcDir.path}/vault.pxc').writeAsBytesSync(_fakeContainer());
      File('${srcDir.path}/vault.pxh').writeAsBytesSync([0x00, 0x01, 0x02, 0x03]);
      await expectLater(
        copyVaultCiphertext(sourceDir: srcDir.path, destDir: dstDir.path),
        throwsA(isA<PyxisOsImportError>()),
      );

      // Non-empty destDir refused without touching pre-existing file
      File('${srcDir.path}/vault.pxh').writeAsBytesSync(_fakeHeader());
      final preExisting = File('${dstDir.path}/keep.txt')
        ..writeAsStringSync('keep');
      await expectLater(
        copyVaultCiphertext(sourceDir: srcDir.path, destDir: dstDir.path),
        throwsA(isA<PyxisOsImportError>()),
      );
      expect(preExisting.existsSync(), isTrue);
    });

    test('refuses header mismatch (pre-copy and post-copy) and cleans up partial files', () async {
      final header = _fakeHeader(0x11);
      final differentHeader = _fakeHeader(0x22);
      _populateSourceVault(srcDir, header: header, addExtras: false);

      // Pre-copy mismatch against expectedHeader
      await expectLater(
        copyVaultCiphertext(
          sourceDir: srcDir.path,
          destDir: dstDir.path,
          expectedHeader: differentHeader,
        ),
        throwsA(
          isA<PyxisOsImportError>().having((e) => e.code, 'code', 'vault-changed'),
        ),
      );
      expect(dstDir.listSync(followLinks: false), isEmpty);

      // Post-copy tampering before verification -> refused AND cleaned up
      await expectLater(
        copyVaultCiphertext(
          sourceDir: srcDir.path,
          destDir: dstDir.path,
          expectedHeader: header,
          debugBeforeVerify: (dest) async {
            final f = File('$dest/vault.pxh');
            final bytes = f.readAsBytesSync();
            bytes[bytes.length - 1] ^= 0xFF;
            f.writeAsBytesSync(bytes);
          },
        ),
        throwsA(
          isA<PyxisOsImportError>().having((e) => e.code, 'code', 'vault-changed'),
        ),
      );
      expect(dstDir.listSync(followLinks: false), isEmpty);
    });

    test('refuses container size mismatch and cleans up partial files on mid-copy failure', () async {
      final header = _fakeHeader();
      _populateSourceVault(srcDir, header: header, addExtras: false);

      // Container truncated before verification -> refused + cleaned up
      await expectLater(
        copyVaultCiphertext(
          sourceDir: srcDir.path,
          destDir: dstDir.path,
          expectedHeader: header,
          debugBeforeVerify: (dest) async {
            File('$dest/vault.pxc').writeAsBytesSync([1, 2, 3]);
          },
        ),
        throwsA(
          isA<PyxisOsImportError>().having((e) => e.code, 'code', 'damaged'),
        ),
      );
      expect(dstDir.listSync(followLinks: false), isEmpty);

      // Failure after container copy (partial state) -> cleaned up completely
      await expectLater(
        copyVaultCiphertext(
          sourceDir: srcDir.path,
          destDir: dstDir.path,
          expectedHeader: header,
          debugAfterContainerCopy: (dest) async {
            expect(File('$dest/vault.pxc').existsSync(), isTrue);
            File('$dest/.vault.pxh.0123456789abcdef.pxtmp')
                .writeAsBytesSync([0x50, 0x59]);
            throw const PyxisOsImportError('simulated disk error');
          },
        ),
        throwsA(isA<PyxisOsImportError>()),
      );
      expect(dstDir.listSync(followLinks: false), isEmpty);
    });
  });

  group('F7 PyxisAppController.importOsVault orchestration', () {
    late Directory root;
    late Directory srcDir;
    late Directory vaultRoot;
    late Directory dstDir;

    const sourceVault = PyxisOsVault(
      device: '/dev/sda1',
      uuid: 'AAAA-1111',
      directory: 'Photos',
      filesystem: 'ext4',
    );
    const targetVolume = PyxisOsVolume(
      device: '/dev/sdb1',
      uuid: 'BBBB-2222',
      filesystem: 'exfat',
      vaults: [],
    );

    setUp(() {
      root = Directory.systemTemp.createTempSync('pyxis-f7-ctrl-');
      srcDir = Directory('${root.path}/src')..createSync();
      vaultRoot = Directory('${root.path}/vaults')..createSync();
      dstDir = Directory('${vaultRoot.path}/${targetVolume.uuid}')..createSync();
      _populateSourceVault(srcDir, addExtras: true);
    });

    tearDown(() {
      if (root.existsSync()) {
        root.deleteSync(recursive: true);
      }
    });

    test('wrong password NEVER calls sysd and leaves destination empty', () async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      final sysdCalls = <Map<String, Object?>>[];
      final ok = await app.importOsVault(
        source: sourceVault,
        targetVolume: targetVolume,
        targetName: 'Imported',
        password: 'wrong-password',
        sourcePathOverride: srcDir.path,
        sysd: (req, {timeout = const Duration(seconds: 5)}) async {
          sysdCalls.add(Map<String, Object?>.from(req));
          return {'result': 'ok'};
        },
      );

      expect(ok, isFalse);
      expect(app.error?.code, 'wrong-password');
      expect(sysdCalls, isEmpty);
      expect(backend.verifiedPassword, isNull);
      expect(backend.unlocked, isFalse);
      expect(app.screen, AppScreen.start);
      expect(app.osExposedUuid, isNull);
      expect(dstDir.listSync(followLinks: false), isEmpty);
    });

    test('invalid folder name NEVER calls backend or sysd', () async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      final sysdCalls = <Map<String, Object?>>[];
      final ok = await app.importOsVault(
        source: sourceVault,
        targetVolume: targetVolume,
        targetName: '../escape',
        password: 'correct-horse-battery',
        sourcePathOverride: srcDir.path,
        sysd: (req, {timeout = const Duration(seconds: 5)}) async {
          sysdCalls.add(Map<String, Object?>.from(req));
          return {'result': 'ok'};
        },
      );

      expect(ok, isFalse);
      expect(app.error?.code, 'invalid-input');
      expect(sysdCalls, isEmpty);
      expect(backend.selectedPath, isNull);
    });

    test('happy path verifies ro, unlocks session, exposes B with create:true, copies ciphertext, and opens imported vault', () async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      final sysdCalls = <Map<String, Object?>>[];
      final ok = await app.importOsVault(
        source: sourceVault,
        targetVolume: targetVolume,
        targetName: 'ImportedVault',
        password: 'correct-horse-battery',
        sourcePathOverride: srcDir.path,
        vaultRootOverride: vaultRoot.path,
        sysd: (req, {timeout = const Duration(seconds: 5)}) async {
          sysdCalls.add(Map<String, Object?>.from(req));
          if (req['op'] == 'session_unlock') {
            return {'result': 'session', 'unlocked': true};
          }
          if (req['op'] == 'vault_expose') {
            return {
              'result': 'vault_exposed',
              'device': req['device'],
              'uuid': targetVolume.uuid,
              'directory': req['directory'],
              'mount_point': dstDir.path,
            };
          }
          return {'result': 'ok'};
        },
      );

      expect(ok, isTrue);
      expect(app.error, isNull);
      expect(app.screen, AppScreen.vault);
      expect(backend.unlocked, isTrue);
      expect(app.osExposedUuid, targetVolume.uuid);
      expect(app.osVault?.directory, 'ImportedVault');
      expect(app.osVault?.uuid, targetVolume.uuid);
      expect(app.osPhrase, isNull);

      expect(sysdCalls.map((c) => c['op']).toList(), [
        'session_unlock',
        'vault_expose',
      ]);
      expect(sysdCalls[1]['device'], targetVolume.device);
      expect(sysdCalls[1]['uuid'], targetVolume.uuid);
      expect(sysdCalls[1]['directory'], 'ImportedVault');
      expect(sysdCalls[1]['create'], isTrue);

      final destNames = dstDir
          .listSync(followLinks: false)
          .map((e) => e.path.split(Platform.pathSeparator).last)
          .toSet();
      expect(destNames, {'vault.pxh', 'vault.pxc'});
      expect(
        File('${dstDir.path}/vault.pxh').readAsBytesSync(),
        File('${srcDir.path}/vault.pxh').readAsBytesSync(),
      );
      expect(
        File('${dstDir.path}/vault.pxc').readAsBytesSync(),
        File('${srcDir.path}/vault.pxc').readAsBytesSync(),
      );
    });

    test('rolls back on copy failure: forgets key, cleans partial files BEFORE vault_release and session_lock', () async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      final sysdOps = <String>[];
      var destEmptyAtRelease = false;

      final ok = await app.importOsVault(
        source: sourceVault,
        targetVolume: targetVolume,
        targetName: 'ImportedVault',
        password: 'correct-horse-battery',
        sourcePathOverride: srcDir.path,
        vaultRootOverride: vaultRoot.path,
        sysd: (req, {timeout = const Duration(seconds: 5)}) async {
          final op = req['op'] as String;
          sysdOps.add(op);
          if (op == 'session_unlock') {
            return {'result': 'session', 'unlocked': true};
          }
          if (op == 'vault_expose') {
            return {
              'result': 'vault_exposed',
              'uuid': targetVolume.uuid,
              'mount_point': dstDir.path,
            };
          }
          if (op == 'vault_release') {
            expect(req['uuid'], targetVolume.uuid);
            destEmptyAtRelease = dstDir.listSync(followLinks: false).isEmpty;
            return {'result': 'ok'};
          }
          if (op == 'session_lock') {
            return {'result': 'session', 'unlocked': false};
          }
          return {'result': 'ok'};
        },
        copyCiphertext: ({
          required sourceDir,
          required destDir,
          expectedHeader,
          onProgress,
        }) => copyVaultCiphertext(
          sourceDir: sourceDir,
          destDir: destDir,
          expectedHeader: expectedHeader,
          onProgress: onProgress,
          debugAfterContainerCopy: (dest) async {
            expect(File('$dest/vault.pxc').existsSync(), isTrue);
            File('$dest/.vault.pxh.abcdef0123456789.pxtmp')
                .writeAsBytesSync([0x50, 0x59]);
            throw const PyxisOsImportError('Target stick disconnected.');
          },
        ),
      );

      expect(ok, isFalse);
      expect(destEmptyAtRelease, isTrue);
      expect(dstDir.listSync(followLinks: false), isEmpty);
      expect(backend.verifiedPassword, isNull);
      expect(backend.unlocked, isFalse);
      expect(app.osExposedUuid, isNull);
      expect(app.osVault, isNull);
      expect(app.screen, AppScreen.start);
      expect(app.error?.message, 'Target stick disconnected.');
      expect(sysdOps, [
        'session_unlock',
        'vault_expose',
        'vault_release',
        'session_lock',
      ]);
    });

    test('rolls back on unlockVerified header mismatch: cleans vault files + .pyxis.lock BEFORE vault_release', () async {
      final backend = _RejectingUnlockVerifiedBackend(writeLockFile: true);
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      final sysdOps = <String>[];
      var destEmptyAtRelease = false;

      final ok = await app.importOsVault(
        source: sourceVault,
        targetVolume: targetVolume,
        targetName: 'ImportedVault',
        password: 'correct-horse-battery',
        sourcePathOverride: srcDir.path,
        vaultRootOverride: vaultRoot.path,
        sysd: (req, {timeout = const Duration(seconds: 5)}) async {
          final op = req['op'] as String;
          sysdOps.add(op);
          if (op == 'session_unlock') {
            return {'result': 'session', 'unlocked': true};
          }
          if (op == 'vault_expose') {
            return {
              'result': 'vault_exposed',
              'uuid': targetVolume.uuid,
              'mount_point': dstDir.path,
            };
          }
          if (op == 'vault_release') {
            destEmptyAtRelease = dstDir.listSync(followLinks: false).isEmpty;
            return {'result': 'ok'};
          }
          return {'result': 'ok'};
        },
      );

      expect(ok, isFalse);
      expect(destEmptyAtRelease, isTrue);
      expect(dstDir.listSync(followLinks: false), isEmpty);
      expect(backend.forgetVerifiedCalls, greaterThanOrEqualTo(1));
      expect(backend.unlocked, isFalse);
      expect(app.osExposedUuid, isNull);
      expect(app.screen, AppScreen.start);
      expect(app.error?.code, 'vault-changed');
      expect(sysdOps, [
        'session_unlock',
        'vault_expose',
        'vault_release',
        'session_lock',
      ]);
    });

    test('refuses vault_expose reply with a different uuid: copies nothing, releases the other uuid, then locks session', () async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      const otherUuid = 'CCCC-3333';
      final otherDir = Directory('${vaultRoot.path}/$otherUuid')..createSync();
      final sentinelHeader = Uint8List.fromList([0x50, 0x59, 0x58, 0x48, 0xEE]);
      File('${otherDir.path}/vault.pxh').writeAsBytesSync(sentinelHeader);

      final sysdCalls = <Map<String, Object?>>[];
      final ok = await app.importOsVault(
        source: sourceVault,
        targetVolume: targetVolume,
        targetName: 'ImportedVault',
        password: 'correct-horse-battery',
        sourcePathOverride: srcDir.path,
        vaultRootOverride: vaultRoot.path,
        sysd: (req, {timeout = const Duration(seconds: 5)}) async {
          sysdCalls.add(Map<String, Object?>.from(req));
          if (req['op'] == 'session_unlock') {
            return {'result': 'session', 'unlocked': true};
          }
          if (req['op'] == 'vault_expose') {
            return {
              'result': 'vault_exposed',
              'device': req['device'],
              'uuid': otherUuid,
              'directory': req['directory'],
              'mount_point': otherDir.path,
            };
          }
          return {'result': 'ok'};
        },
      );

      expect(ok, isFalse);
      expect(app.error?.code, 'vault-changed');
      expect(
        app.error?.message,
        'The target stick changed; nothing was copied.',
      );
      expect(sysdCalls.map((c) => c['op']).toList(), [
        'session_unlock',
        'vault_expose',
        'vault_release',
        'session_lock',
      ]);
      expect(sysdCalls[2]['uuid'], otherUuid);
      // Nothing copied into either stick's directory, and C's existing file was not touched.
      expect(dstDir.listSync(followLinks: false), isEmpty);
      expect(
        File('${otherDir.path}/vault.pxh').readAsBytesSync(),
        sentinelHeader,
      );
      expect(File('${otherDir.path}/vault.pxc').existsSync(), isFalse);
      expect(backend.verifiedPassword, isNull);
      expect(backend.unlocked, isFalse);
      expect(app.osExposedUuid, isNull);
      expect(app.osVault, isNull);
      expect(app.screen, AppScreen.start);
    });

    test('refuses mismatched mount_point or missing uuid in vault_expose reply without copying or deleting', () async {
      final sentinelHeader = Uint8List.fromList([0x50, 0x59, 0x58, 0x48, 0xAB]);
      File('${dstDir.path}/vault.pxh').writeAsBytesSync(sentinelHeader);

      final badMountPoints = <Object?>[
        dstDir.path, // writable temp dir, not /run/pyxis/vaults/<uuid>
        '/run/pyxis/mounts/${targetVolume.uuid}',
        '/run/pyxis/vaults/OTHER-9999',
        '/run/pyxis/vaults/${targetVolume.uuid}/',
        '/run/pyxis/vaults/${targetVolume.uuid}/../other',
        '',
        null,
      ];

      for (final badMountPoint in badMountPoints) {
        final backend = FakePyxisBackend();
        final app = PyxisAppController(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        final sysdCalls = <Map<String, Object?>>[];
        final ok = await app.importOsVault(
          source: sourceVault,
          targetVolume: targetVolume,
          targetName: 'ImportedVault',
          password: 'correct-horse-battery',
          sourcePathOverride: srcDir.path,
          // Deliberately omit vaultRootOverride so the real /run/pyxis/vaults/<uuid> rule is checked.
          sysd: (req, {timeout = const Duration(seconds: 5)}) async {
            sysdCalls.add(Map<String, Object?>.from(req));
            if (req['op'] == 'session_unlock') {
              return {'result': 'session', 'unlocked': true};
            }
            if (req['op'] == 'vault_expose') {
              return {
                'result': 'vault_exposed',
                'uuid': targetVolume.uuid,
                'mount_point': ?badMountPoint,
              };
            }
            return {'result': 'ok'};
          },
        );

        expect(ok, isFalse, reason: 'mount_point=$badMountPoint');
        expect(
          app.error?.message,
          'pyxisOS gave an invalid answer.',
          reason: 'mount_point=$badMountPoint',
        );
        expect(
          sysdCalls.map((c) => c['op']).toList(),
          ['session_unlock', 'vault_expose', 'vault_release', 'session_lock'],
          reason: 'mount_point=$badMountPoint',
        );
        expect(sysdCalls[2]['uuid'], targetVolume.uuid);
        expect(
          File('${dstDir.path}/vault.pxh').readAsBytesSync(),
          sentinelHeader,
          reason: 'pre-existing file must be untouched for mount_point=$badMountPoint',
        );
        expect(File('${dstDir.path}/vault.pxc').existsSync(), isFalse);
        expect(backend.verifiedPassword, isNull);
        expect(backend.unlocked, isFalse);
        expect(app.osExposedUuid, isNull);
        expect(app.osVault, isNull);
      }

      // Missing uuid in vault_expose reply is also refused and locks the session.
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });
      final sysdCalls = <Map<String, Object?>>[];
      final ok = await app.importOsVault(
        source: sourceVault,
        targetVolume: targetVolume,
        targetName: 'ImportedVault',
        password: 'correct-horse-battery',
        sourcePathOverride: srcDir.path,
        vaultRootOverride: vaultRoot.path,
        sysd: (req, {timeout = const Duration(seconds: 5)}) async {
          sysdCalls.add(Map<String, Object?>.from(req));
          if (req['op'] == 'session_unlock') {
            return {'result': 'session', 'unlocked': true};
          }
          if (req['op'] == 'vault_expose') {
            return {'result': 'vault_exposed', 'mount_point': dstDir.path};
          }
          return {'result': 'ok'};
        },
      );
      expect(ok, isFalse);
      expect(app.error?.message, 'pyxisOS gave an invalid answer.');
      expect(sysdCalls.map((c) => c['op']).toList(), [
        'session_unlock',
        'vault_expose',
        'session_lock',
      ]);
      expect(File('${dstDir.path}/vault.pxh').readAsBytesSync(), sentinelHeader);
      expect(File('${dstDir.path}/vault.pxc').existsSync(), isFalse);
    });

    test('destination that already holds files fails with already-exists and leaves existing files untouched', () async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      final existingHeader = _fakeHeader(0xCC);
      final existingContainer = Uint8List.fromList([9, 8, 7, 6, 5, 4, 3, 2]);
      final existingLock = Uint8List.fromList([0x4C, 0x4F, 0x43, 0x4B]);
      File('${dstDir.path}/vault.pxh').writeAsBytesSync(existingHeader);
      File('${dstDir.path}/vault.pxc').writeAsBytesSync(existingContainer);
      File('${dstDir.path}/.pyxis.lock').writeAsBytesSync(existingLock);
      File('${dstDir.path}/notes.txt').writeAsStringSync('keep me');

      final sysdCalls = <Map<String, Object?>>[];
      final ok = await app.importOsVault(
        source: sourceVault,
        targetVolume: targetVolume,
        targetName: 'ImportedVault',
        password: 'correct-horse-battery',
        sourcePathOverride: srcDir.path,
        vaultRootOverride: vaultRoot.path,
        sysd: (req, {timeout = const Duration(seconds: 5)}) async {
          sysdCalls.add(Map<String, Object?>.from(req));
          if (req['op'] == 'session_unlock') {
            return {'result': 'session', 'unlocked': true};
          }
          if (req['op'] == 'vault_expose') {
            return {
              'result': 'vault_exposed',
              'uuid': targetVolume.uuid,
              'mount_point': dstDir.path,
            };
          }
          return {'result': 'ok'};
        },
      );

      expect(ok, isFalse);
      expect(app.error?.code, 'already-exists');
      expect(sysdCalls.map((c) => c['op']).toList(), [
        'session_unlock',
        'vault_expose',
        'vault_release',
        'session_lock',
      ]);
      expect(sysdCalls[2]['uuid'], targetVolume.uuid);
      // Every pre-existing file — including vault.pxh, vault.pxc, .pyxis.lock —
      // must remain completely untouched.
      expect(File('${dstDir.path}/vault.pxh').readAsBytesSync(), existingHeader);
      expect(
        File('${dstDir.path}/vault.pxc').readAsBytesSync(),
        existingContainer,
      );
      expect(
        File('${dstDir.path}/.pyxis.lock').readAsBytesSync(),
        existingLock,
      );
      expect(File('${dstDir.path}/notes.txt').readAsStringSync(), 'keep me');
      expect(backend.verifiedPassword, isNull);
      expect(backend.unlocked, isFalse);
      expect(app.osExposedUuid, isNull);
      expect(app.osVault, isNull);
    });

    test('failure after copy (while entering vault) locks backend and removes copied files BEFORE vault_release', () async {
      final backend = _FailingEnterVaultBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      final sysdOps = <String>[];
      var destEmptyAtRelease = false;

      final ok = await app.importOsVault(
        source: sourceVault,
        targetVolume: targetVolume,
        targetName: 'ImportedVault',
        password: 'correct-horse-battery',
        sourcePathOverride: srcDir.path,
        vaultRootOverride: vaultRoot.path,
        sysd: (req, {timeout = const Duration(seconds: 5)}) async {
          final op = req['op'] as String;
          sysdOps.add(op);
          if (op == 'session_unlock') {
            return {'result': 'session', 'unlocked': true};
          }
          if (op == 'vault_expose') {
            return {
              'result': 'vault_exposed',
              'uuid': targetVolume.uuid,
              'mount_point': dstDir.path,
            };
          }
          if (op == 'vault_release') {
            expect(req['uuid'], targetVolume.uuid);
            destEmptyAtRelease = dstDir.listSync(followLinks: false).isEmpty;
            return {'result': 'ok'};
          }
          return {'result': 'ok'};
        },
      );

      expect(ok, isFalse);
      expect(backend.lockCalls, 1);
      expect(destEmptyAtRelease, isTrue);
      expect(dstDir.listSync(followLinks: false), isEmpty);
      expect(backend.unlocked, isFalse);
      expect(app.osExposedUuid, isNull);
      expect(app.osVault, isNull);
      expect(app.screen, AppScreen.start);
      expect(app.error?.code, 'damaged');
      expect(sysdOps, [
        'session_unlock',
        'vault_expose',
        'vault_release',
        'session_lock',
      ]);
    });
  });

  group('F7 widget tests (PyxisOsImportButton & PyxisOsImportScreen)', () {
    testWidgets('PyxisOsImportButton is offered only when another writable volume B is mounted', (
      tester,
    ) async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      const sourceExt4 = PyxisOsVault(
        device: '/dev/sda1',
        uuid: 'AAAA-1111',
        directory: 'Archive',
        filesystem: 'ext4',
      );
      const volA = PyxisOsVolume(
        device: '/dev/sda1',
        uuid: 'AAAA-1111',
        filesystem: 'ext4',
        vaults: [sourceExt4],
      );
      const volB = PyxisOsVolume(
        device: '/dev/sdb1',
        uuid: 'BBBB-2222',
        filesystem: 'vfat',
        vaults: [],
      );

      // Only stick A -> hidden.
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: Scaffold(
            body: PyxisOsImportButton(
              controller: app,
              source: sourceExt4,
              volumes: const [volA],
              busy: false,
            ),
          ),
        ),
      );
      expect(find.text('Import to another stick'), findsNothing);

      // Stick A + writable stick B -> visible even when A is read-only ext4.
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: Scaffold(
            body: PyxisOsImportButton(
              controller: app,
              source: sourceExt4,
              volumes: const [volA, volB],
              busy: false,
            ),
          ),
        ),
      );
      expect(find.text('Import to another stick'), findsOneWidget);
    });

    testWidgets('PyxisOsImportScreen shows phrase, validates wrong password without sysd, then imports and lands in vault', (
      tester,
    ) async {
      final root = Directory.systemTemp.createTempSync('pyxis-f7-ui-');
      final srcDir = Directory('${root.path}/src')..createSync();
      final vaultRoot = Directory('${root.path}/vaults')..createSync();
      final dstDir = Directory('${vaultRoot.path}/BBBB-2222')..createSync();
      _populateSourceVault(srcDir, addExtras: true);
      addTearDown(() {
        if (root.existsSync()) root.deleteSync(recursive: true);
      });

      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      const sourceVault = PyxisOsVault(
        device: '/dev/sda1',
        uuid: 'AAAA-1111',
        directory: 'Photos',
        filesystem: 'vfat',
      );
      const targetB = PyxisOsVolume(
        device: '/dev/sdb1',
        uuid: 'BBBB-2222',
        filesystem: 'exfat',
        vaults: [],
      );

      final sysdCalls = <Map<String, Object?>>[];
      Future<Map<String, dynamic>> fakeSysd(
        Map<String, Object?> req, {
        Duration timeout = const Duration(seconds: 5),
      }) async {
        sysdCalls.add(Map<String, Object?>.from(req));
        if (req['op'] == 'session_unlock') {
          return {'result': 'session', 'unlocked': true};
        }
        if (req['op'] == 'vault_expose') {
          return {
            'result': 'vault_exposed',
            'uuid': targetB.uuid,
            'mount_point': dstDir.path,
          };
        }
        return {'result': 'ok'};
      }

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ListenableBuilder(
            listenable: app,
            builder: (context, _) {
              if (app.screen == AppScreen.vault) {
                return const Scaffold(body: Text('IMPORTED_VAULT_OPEN'));
              }
              return Scaffold(
                body: Center(
                  child: FilledButton(
                    onPressed: () {
                      Navigator.of(context).push<void>(
                        MaterialPageRoute<void>(
                          builder: (_) => PyxisOsImportScreen(
                            controller: app,
                            source: sourceVault,
                            targets: const [targetB],
                            loadPhrase: (_) async =>
                                const PhraseResult('shown', 'blue heron dawn'),
                            sourcePathOverride: srcDir.path,
                            vaultRootOverride: vaultRoot.path,
                            sysd: fakeSysd,
                          ),
                        ),
                      );
                    },
                    child: const Text('Open Import'),
                  ),
                ),
              );
            },
          ),
        ),
      );

      await tester.tap(find.text('Open Import'));
      await tester.pumpAndSettle();

      // Anti-evil-maid phrase for source vault is shown before password entry.
      expect(find.text('Your phrase'), findsOneWidget);
      expect(find.textContaining('blue heron dawn'), findsOneWidget);

      // Folder name field is pre-filled with source directory name.
      final nameField = find.widgetWithText(TextField, 'New vault folder name');
      final pwField = find.widgetWithText(TextField, 'Source vault password');
      expect(nameField, findsOneWidget);
      expect(pwField, findsOneWidget);

      // Enter a new folder name and submit it to advance keyboard focus to password.
      await tester.enterText(nameField, 'PhotosCopy');
      await tester.testTextInput.receiveAction(TextInputAction.next);
      await tester.pumpAndSettle();
      expect(
        tester.widget<TextField>(pwField).focusNode?.hasFocus,
        isTrue,
        reason: 'submitting folder name should focus the password field',
      );

      // Wrong password: shows error, clears field, makes ZERO sysd calls.
      await tester.enterText(pwField, 'bad-password');
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pumpAndSettle();

      expect(find.text('Wrong password.'), findsOneWidget);
      expect(sysdCalls, isEmpty);
      expect(
        tester.widget<TextField>(pwField).controller?.text,
        isEmpty,
      );
      expect(
        tester.widget<TextField>(pwField).focusNode?.hasFocus,
        isTrue,
        reason: 'wrong password should re-focus the password field',
      );

      // Correct password: runs sysd, copies ciphertext, pops import screen, lands in vault.
      await tester.enterText(pwField, 'correct-horse-battery');
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pump();
      // Interleave real I/O turns and widget pumps until the async copy finishes.
      for (var i = 0; i < 100 && app.busy; i++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 10)),
        );
        await tester.pump();
      }
      expect(app.busy, isFalse);
      await tester.pumpAndSettle();

      expect(find.text('IMPORTED_VAULT_OPEN'), findsOneWidget);
      expect(sysdCalls.map((c) => c['op']).toList(), [
        'session_unlock',
        'vault_expose',
      ]);
      expect(sysdCalls[1]['directory'], 'PhotosCopy');
      expect(sysdCalls[1]['create'], isTrue);
      expect(
        dstDir
            .listSync(followLinks: false)
            .map((e) => e.path.split(Platform.pathSeparator).last)
            .toSet(),
        {'vault.pxh', 'vault.pxc'},
      );
    });
  });
}
