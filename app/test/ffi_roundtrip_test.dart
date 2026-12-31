import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/backend.dart';
import 'package:pyxis/platform/pyxis_loader.dart';

import 'ffi_test_helper.dart';

void main() {
  final ffiLibPath = resolveTestFfiLibrary();
  final hasFfiLib = ffiLibPath != null;

  test(
    'Dart <-> Rust FFI end-to-end vault create, import, raw-byte read, and lock',
    () async {
      await initPyxisBridge(libraryPath: ffiLibPath);

      final root = await Directory.systemTemp.createTemp('pyxis_ffi_dart_');
      final cfgDir = await Directory('${root.path}/cfg').create();
      final vaultDir = await Directory('${root.path}/vault').create();
      final srcDir = await Directory('${root.path}/src').create();

      final app = createApp(configDir: cfgDir.path, dataDir: cfgDir.path);
      try {
        final info = app.appInfo();
        expect(info.version, isNotEmpty);

        final presets = kdfPresets();
        expect(presets.presets, isNotEmpty);

        // Appearance settings survive a full save -> get round trip over FFI.
        final initialSettings = app.getSettings();
        final themed = await app.saveSettings(
          settings: FfiSettingsInput(
            autoLockMinutes: initialSettings.autoLockMinutes,
            lockWhenHidden: initialSettings.lockWhenHidden,
            playbackKeepsUnlocked: initialSettings.playbackKeepsUnlocked,
            rememberLastVault: initialSettings.rememberLastVault,
            themeMode: 'system',
            darkSurface: 'nord',
            lightSurface: 'paper',
            accentPreset: 'teal',
            customAccentHex: '#00ff00',
            uiDensity: 'compact',
            textScale: 'large',
            reducedMotion: true,
          ),
        );
        expect(themed.themeMode, 'system');
        expect(themed.darkSurface, 'nord');
        expect(themed.lightSurface, 'paper');
        expect(themed.accentPreset, 'teal');
        expect(themed.customAccentHex, '#00FF00');
        expect(themed.uiDensity, 'compact');
        expect(themed.textScale, 'large');
        expect(themed.reducedMotion, isTrue);
        final reloadedSettings = app.getSettings();
        expect(reloadedSettings.themeMode, 'system');
        expect(reloadedSettings.customAccentHex, '#00FF00');
        // Clearing the custom color keeps the preset active.
        final cleared = await app.saveSettings(
          settings: FfiSettingsInput(
            autoLockMinutes: initialSettings.autoLockMinutes,
            lockWhenHidden: initialSettings.lockWhenHidden,
            playbackKeepsUnlocked: initialSettings.playbackKeepsUnlocked,
            rememberLastVault: initialSettings.rememberLastVault,
            customAccentHex: '',
          ),
        );
        expect(cleared.customAccentHex, isNull);
        expect(cleared.accentPreset, 'teal');

        final folder = await app.selectFolderPath(path: vaultDir.path);
        expect(folder.kind, 'empty');

        await app.createVault(
          password: 'dart-ffi-test-password',
          algorithm: 'xchacha20poly1305',
          strength: 'low',
          pageSize: 4096,
          pageCount: 64,
        );

        final pngBytes = <int>[
          0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00,
          0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
          0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE,
          0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63,
          0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD,
          0x8D, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
          0x42, 0x60, 0x82,
        ];
        final imgFile = File('${srcDir.path}/pixel.png');
        await imgFile.writeAsBytes(pngBytes);

        app.onDragDrop(kind: 'drop', paths: [imgFile.path]);
        final added = await app.importDropped(prefix: '', wipe: false);
        expect(added.added.toInt(), 1);

        final listed = await app.listEntries();
        expect(listed.entries.length, 1);
        final entry = listed.entries.first;
        expect(entry.name, 'pixel.png');
        expect(entry.kind, 'image');

        final full = await app.getImage(id: entry.id);
        expect(full.mime, 'image/png');
        expect(full.bytes, pngBytes);

        final thumb = await app.getThumbnail(id: entry.id);
        expect(thumb.bytes, isNotEmpty);

        // File-manager folder, tags, container integrity check, password change,
        // lock, wrong-password refusal, and unlock with the new password.
        await app.fmMkdir(path: 'Album');
        await app.tagsAdd(
          items: [FfiItemRef.entry(id: entry.id)],
          tag: 'Sample',
        );
        final tagged = await app.listEntries();
        expect(tagged.folders, contains('Album'));
        expect(tagged.entries.first.tags, contains('Sample'));

        final check = await app.checkContainer();
        expect(check.fullyOk, isTrue);

        await app.protectVault();
        expect((await app.vaultDetails()).protection!.isOn, isTrue);

        await app.changePassword(
          currentPassword: 'dart-ffi-test-password',
          newPassword: 'dart-ffi-new-password',
        );
        await app.lock();

        await expectLater(
          app.getImage(id: entry.id),
          throwsA(
            isA<FfiError>().having((e) => e.code, 'code', 'locked'),
          ),
        );

        // `lock()` clears the picked folder via `forget_picked_folder()`, so
        // re-select the vault directory before testing re-unlock.
        final reopenedFolder = await app.selectFolderPath(path: vaultDir.path);
        expect(reopenedFolder.kind, 'vault');

        await expectLater(
          app.unlock(password: 'dart-ffi-test-password'),
          throwsA(
            isA<FfiError>().having((e) => e.code, 'code', 'wrong-password'),
          ),
        );
        await app.unlock(password: 'dart-ffi-new-password');

        // Live FFI text & Markdown editor round-trip (funcIds 83, 84, 85).
        final note = await app.createTextFile(
          folder: 'Album',
          fileName: 'notes.md',
          content: '# Hello\nFirst draft',
        );
        expect(note.name, 'Album/notes.md');
        expect(note.kind, 'text');
        expect(
          await app.readTextFile(entryId: note.id),
          '# Hello\nFirst draft',
        );
        final savedNote = await app.saveTextFile(
          entryId: note.id,
          content: '# Hello\nSaved via FFI',
        );
        expect(savedNote.id, note.id);
        expect(
          await app.readTextFile(entryId: note.id),
          '# Hello\nSaved via FFI',
        );

        // Live FFI full-text note search, EXIF scrubber, and duplicate finder (funcIds 86, 87, 88).
        final searchJson = await app.searchTextFiles(query: 'Saved via FFI');
        final searchHits = (jsonDecode(searchJson) as List<dynamic>)
            .map((e) => TextSearchHit.fromJson(e as Map<String, dynamic>))
            .toList();
        expect(searchHits, hasLength(1));
        expect(searchHits.first.entryId, note.id);
        expect(searchHits.first.lineNumber, 2);

        final stripJson = await app.stripImageMetadata(entryId: entry.id);
        final stripRes = StripMetadataResult.fromJson(
          jsonDecode(stripJson) as Map<String, dynamic>,
        );
        expect(stripRes.entryId, entry.id);
        expect(stripRes.hadMetadata, isFalse);

        // Create an identical duplicate note and verify findDuplicates detects it.
        await app.createTextFile(
          folder: 'Album',
          fileName: 'notes_copy.md',
          content: '# Hello\nSaved via FFI',
        );
        final dupJson = await app.findDuplicates();
        final dupRes = DuplicateScanResult.fromJson(
          jsonDecode(dupJson) as Map<String, dynamic>,
        );
        expect(dupRes.groups, hasLength(1));
        expect(dupRes.duplicateFiles, 1);
        expect(dupRes.reclaimableBytes, savedNote.size.toInt());

        await app.fmDelete(items: [const FfiItemRef.folder(path: 'Album')]);
        final afterDel = await app.listEntries();
        expect(afterDel.folders, isNot(contains('Album')));
        await app.lock();

        // Also verify AES-256-GCM algorithm string is accepted by Rust FFI.
        final aesVaultDir = await Directory('${root.path}/vault_aes').create();
        final aesFolder = await app.selectFolderPath(path: aesVaultDir.path);
        expect(aesFolder.kind, 'empty');
        await app.createVault(
          password: 'dart-ffi-aes-password',
          algorithm: 'aes256gcm',
          strength: 'low',
          pageSize: 4096,
          pageCount: 64,
        );
        await app.lock();
      } finally {
        await app.shutdown();
        await root.delete(recursive: true);
      }
    },
    skip: !hasFfiLib,
  );
}
