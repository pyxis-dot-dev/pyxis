import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:pyxis/platform/pyxis_os.dart';

/// Fixed mount root where `pyxis-sysd` mounts removable volumes read-only
/// (`LAW-03.3`).
const String kPyxisOsMountsRoot = '/run/pyxis/mounts';

/// Default Linux mount table path inspected by [listMountedVolumes].
const String kProcMountinfoPath = '/proc/self/mountinfo';

/// pyxisOS (F9): finding vaults on USB sticks through pyxis-sysd.
///
/// Every stick starts blocked (LAW-03.7). The user allows one; sysd mounts
/// its volume read-only under `/run/pyxis/mounts/<uuid>` (LAW-03.3); the app
/// lists the vault folders there. Nothing here writes anything.

/// A USB storage device as usbguard sees it.
class PyxisOsStick {
  const PyxisOsStick({
    required this.id,
    required this.allowed,
    required this.storageOnly,
    this.bootMedium = false,
    required this.name,
    required this.serial,
  });

  final int id;
  final bool allowed;
  final bool storageOnly;
  final bool bootMedium;
  final String name;
  final String serial;

  String get label {
    final n = name.trim();
    return n.isEmpty ? 'USB stick' : n;
  }
}

/// One vault folder on a read-only mounted volume.
class PyxisOsVault {
  const PyxisOsVault({
    required this.device,
    required this.uuid,
    required this.directory,
    required this.filesystem,
    this.hasPhraseFiles = false,
  });

  final String device;
  final String uuid;
  final String directory;
  final String filesystem;

  /// The folder has a `pyxisos-phrase` folder. Anyone can make one, so this
  /// says nothing about the phrase itself (LAW-04.6); [showPhrase] does.
  final bool hasPhraseFiles;

  /// The read-only copy (LAW-03.3).
  String get readOnlyPath => '/run/pyxis/mounts/$uuid/$directory';

  /// Only these filesystems can be written (LAW-03.4, F1): FAT32 and exFAT.
  bool get writable => filesystem == 'vfat' || filesystem == 'exfat';
}

/// A mounted volume and the vault folders on it.
class PyxisOsVolume {
  const PyxisOsVolume({
    required this.device,
    required this.uuid,
    required this.filesystem,
    required this.vaults,
    this.syncedVaults = const [],
  });

  final String device;
  final String uuid;
  final String filesystem;
  final List<PyxisOsVault> vaults;

  /// Names of the folders with a vault for a synced folder, which pyxisOS
  /// can't open yet. They are listed so that they don't seem to be missing.
  final List<String> syncedVaults;

  /// The names of all vault folders, which a new one can't have.
  Iterable<String> get folderNames => vaults
      .map((vault) => vault.directory)
      .followedBy(syncedVaults);

  bool get writable => filesystem == 'vfat' || filesystem == 'exfat';

  String get label {
    final fs = filesystem.isEmpty ? 'USB' : filesystem.toUpperCase();
    return 'USB stick ($fs · $uuid)';
  }
}

/// Parses a `usb_storage_list` reply from pyxis-sysd.
///
/// `boot_medium` defaults to `false` when absent or malformed (fail safe
/// toward offering a stick rather than hiding a user's vault stick).
List<PyxisOsStick> parseSticksReply(Map<String, dynamic> reply) {
  final devices = reply['devices'];
  if (devices is! List) return const [];
  return [
    for (final d in devices)
      if (d is Map<String, dynamic> && d['id'] is int)
        PyxisOsStick(
          id: d['id'] as int,
          allowed: d['allowed'] == true,
          storageOnly: d['storage_only'] == true,
          bootMedium: d['boot_medium'] == true,
          name: d['name'] is String ? d['name'] as String : '',
          serial: d['serial'] is String ? d['serial'] as String : '',
        ),
  ];
}

Future<List<PyxisOsStick>> listSticks() async =>
    parseSticksReply(await sysdCall({'op': 'usb_storage_list'}));

Future<void> allowStick(int id) =>
    sysdCall({'op': 'usb_storage_allow', 'id': id});

/// Unmounts the volume [uuid]. True if sysd also blocked its stick again. It
/// does not while another volume of the same USB device is mounted (M8).
Future<bool> ejectVolume(String uuid, {SysdCaller call = sysdCall}) async {
  final reply = await call({
    'op': 'device_eject',
    'uuid': uuid,
  }, timeout: const Duration(seconds: 60));
  return reply['usb_blocked'] == true;
}

/// Mounts every listed volume read-only and returns those that sysd could
/// mount, with their vault folders. Volumes of a just-allowed stick take a
/// moment to appear, so this waits up to [wait] for at least one whose UUID
/// is not in [known] (the volumes already shown, e.g. of another stick that
/// is still mounted).
Future<List<PyxisOsVolume>> findVolumes({
  Duration wait = const Duration(seconds: 15),
  Set<String> known = const {},
}) async {
  final deadline = DateTime.now().add(wait);
  while (true) {
    final reply = await sysdCall({'op': 'devices_list'});
    final devices = reply['devices'];
    final volumes = <PyxisOsVolume>[];
    if (devices is List) {
      for (final d in devices) {
        if (d is! Map<String, dynamic>) continue;
        final device = d['device'];
        if (device is! String) continue;
        Object? uuid;
        Object? fs;
        try {
          final mounted = await sysdCall({
            'op': 'device_mount',
            'device': device,
          }, timeout: const Duration(seconds: 40));
          uuid = mounted['uuid'];
          fs = mounted['filesystem'];
        } on SysdError catch (e) {
          // Already mounted (a refresh): sysd's listing has the same facts.
          if (e.code != 'conflict') continue;
          uuid = d['uuid'];
          fs = d['filesystem'];
        }
        if (uuid is! String) continue;
        final filesystem = fs is String ? fs : '';
        final folders = await _vaultFolders(device, uuid, filesystem);
        volumes.add(
          PyxisOsVolume(
            device: device,
            uuid: uuid,
            filesystem: filesystem,
            vaults: folders.vaults,
            syncedVaults: folders.synced,
          ),
        );
      }
    }
    if (volumes.any((v) => !known.contains(v.uuid)) ||
        DateTime.now().isAfter(deadline)) {
      return volumes;
    }
    await Future<void>.delayed(const Duration(seconds: 1));
  }
}

bool _isOctalDigit(int byte) => byte >= 0x30 && byte <= 0x37;

String _unescapeMountinfoField(String raw) {
  if (!raw.contains(r'\')) return raw;
  final rawBytes = utf8.encode(raw);
  final out = <int>[];
  var i = 0;
  while (i < rawBytes.length) {
    if (rawBytes[i] == 0x5C &&
        i + 3 < rawBytes.length &&
        _isOctalDigit(rawBytes[i + 1]) &&
        _isOctalDigit(rawBytes[i + 2]) &&
        _isOctalDigit(rawBytes[i + 3])) {
      final value =
          ((rawBytes[i + 1] - 0x30) << 6) |
          ((rawBytes[i + 2] - 0x30) << 3) |
          (rawBytes[i + 3] - 0x30);
      out.add(value & 0xFF);
      i += 4;
    } else {
      out.add(rawBytes[i]);
      i++;
    }
  }
  return utf8.decode(out, allowMalformed: true);
}

/// Parses Linux `/proc/self/mountinfo` into a map from unescaped mount point
/// path (field 5) to filesystem type (first field after the `" - "` separator).
/// When multiple mounts share a mount point, the last (topmost) entry wins.
Map<String, String> parseMountinfo(String content) {
  final mounts = <String, String>{};
  for (final rawLine in const LineSplitter().convert(content)) {
    final line = rawLine.trim();
    if (line.isEmpty) continue;
    final fields = line.split(' ');
    if (fields.length < 10) continue;
    final sepIndex = fields.indexOf('-', 6);
    if (sepIndex < 6 || sepIndex + 1 >= fields.length) continue;
    final mountPoint = _unescapeMountinfoField(fields[4]);
    final fsType = _unescapeMountinfoField(fields[sepIndex + 1]);
    if (mountPoint.isNotEmpty && fsType.isNotEmpty) {
      mounts[mountPoint] = fsType;
    }
  }
  return mounts;
}

/// Lists removable volumes currently reported by `pyxis-sysd` (`devices_list`)
/// that have an active mount entry in [mountinfoPath] (default
/// `/proc/self/mountinfo`) at exactly `<mountRoot>/<uuid>` with an allowlisted
/// filesystem (`vfat`/`exfat` for writable targets; `ext4` read-only source).
/// Pure read-only inspection: never calls `device_mount` and never writes
/// audit log lines in `pyxis-sysd`.
Future<List<PyxisOsVolume>> listMountedVolumes({
  SysdCaller? call,
  String mountRoot = kPyxisOsMountsRoot,
  String mountinfoPath = kProcMountinfoPath,
}) async {
  final activeMounts = parseMountinfo(await File(mountinfoPath).readAsString());
  final normalizedRoot = mountRoot.endsWith('/')
      ? mountRoot.substring(0, mountRoot.length - 1)
      : mountRoot;
  final invoke = call ?? sysdCall;
  final reply = await invoke({'op': 'devices_list'});
  final devices = reply['devices'];
  if (devices is! List) return const [];
  final volumes = <PyxisOsVolume>[];
  for (final d in devices) {
    if (d is! Map<String, dynamic>) continue;
    final device = d['device'];
    final uuid = d['uuid'];
    final fs = d['filesystem'];
    if (device is! String || uuid is! String || uuid.isEmpty) continue;
    if (uuid == '.' ||
        uuid == '..' ||
        uuid.contains('/') ||
        uuid.contains(r'\')) {
      continue;
    }
    final mountPath = '$normalizedRoot/$uuid';
    final mountedFs = activeMounts[mountPath];
    if (mountedFs == null ||
        (mountedFs != 'vfat' && mountedFs != 'exfat' && mountedFs != 'ext4')) {
      continue;
    }
    if (fs is String && fs.isNotEmpty && fs != mountedFs) {
      continue;
    }
    final type = await FileSystemEntity.type(mountPath, followLinks: false);
    if (type != FileSystemEntityType.directory) continue;
    final folders = await _vaultFolders(
      device,
      uuid,
      mountedFs,
      mountRoot: normalizedRoot,
    );
    volumes.add(
      PyxisOsVolume(
        device: device,
        uuid: uuid,
        filesystem: mountedFs,
        vaults: folders.vaults,
        syncedVaults: folders.synced,
      ),
    );
  }
  return volumes;
}

/// Folders directly under the volume root that hold regular `vault.pxh` and
/// `vault.pxc` files, and the names of those with a `vault.pxh` file and a
/// `packs` folder instead (never following symlinks).
Future<({List<PyxisOsVault> vaults, List<String> synced})> _vaultFolders(
  String device,
  String uuid,
  String filesystem, {
  String mountRoot = kPyxisOsMountsRoot,
}) async {
  final root = Directory('$mountRoot/$uuid');
  final found = <PyxisOsVault>[];
  final synced = <String>[];
  try {
    await for (final entry in root.list(followLinks: false)) {
      if (entry is! Directory) continue;
      final name = entry.uri.pathSegments
          .where((s) => s.isNotEmpty)
          .lastOrNull;
      if (name == null || name.startsWith('.')) continue;
      final header = File('${entry.path}/vault.pxh');
      final headerType = await FileSystemEntity.type(
        header.path,
        followLinks: false,
      );
      if (headerType != FileSystemEntityType.file) continue;
      final container = File('${entry.path}/vault.pxc');
      final containerType = await FileSystemEntity.type(
        container.path,
        followLinks: false,
      );
      if (containerType == FileSystemEntityType.notFound) {
        final packsType = await FileSystemEntity.type(
          '${entry.path}/packs',
          followLinks: false,
        );
        if (packsType == FileSystemEntityType.directory) {
          synced.add(Uri.decodeComponent(name));
        }
      }
      if (containerType != FileSystemEntityType.file) continue;
      final phraseType = await FileSystemEntity.type(
        '${entry.path}/pyxisos-phrase',
        followLinks: false,
      );
      found.add(
        PyxisOsVault(
          device: device,
          uuid: uuid,
          directory: Uri.decodeComponent(name),
          filesystem: filesystem,
          hasPhraseFiles: phraseType == FileSystemEntityType.directory,
        ),
      );
    }
  } on FileSystemException {
    return (vaults: const <PyxisOsVault>[], synced: const <String>[]);
  }
  found.sort((a, b) => a.directory.compareTo(b.directory));
  synced.sort();
  return (vaults: found, synced: synced);
}

/// What sysd says about the anti-evil-maid phrase (LAW-04.6).
class PhraseResult {
  const PhraseResult(this.state, [this.phrase]);

  /// `shown`, `none_saved`, `not_unsealed`, `no_tpm`, or `error`.
  final String state;
  final String? phrase;
}

Future<PhraseResult> showPhrase(PyxisOsVault vault) async {
  try {
    final reply = await sysdCall({
      'op': 'phrase_show',
      'uuid': vault.uuid,
      'directory': vault.directory,
    }, timeout: const Duration(seconds: 40));
    final state = reply['state'];
    final phrase = reply['phrase'];
    return PhraseResult(
      state is String ? state : 'error',
      phrase is String ? phrase : null,
    );
  } catch (_) {
    return const PhraseResult('error');
  }
}

/// sysd: the session is unlocked, then [vault]'s folder becomes writable at
/// `/run/pyxis/vaults/<uuid>` (LAW-03.4). Returns that path.
Future<String> exposeVault(PyxisOsVault vault, {bool create = false}) async {
  await sysdCall({'op': 'session_unlock'});
  final reply = await sysdCall({
    'op': 'vault_expose',
    'device': vault.device,
    'uuid': vault.uuid,
    'directory': vault.directory,
    'create': create,
  }, timeout: const Duration(seconds: 60));
  final mountPoint = reply['mount_point'];
  if (mountPoint is! String) {
    throw const SysdError('invalid_reply', 'pyxisOS gave an invalid answer.');
  }
  return mountPoint;
}

/// sysd: lock the session, which ends every write exposure.
Future<void> lockSession() async {
  try {
    await sysdCall({'op': 'session_lock'}, timeout: const Duration(seconds: 30));
  } catch (_) {
    // The UI is locking anyway; panic lock is the fallback.
  }
}

/// LAW-05.3: the panic lock. sysd kills this process as step 2, so the
/// reply usually never arrives.
Future<void> panicLock() async {
  try {
    await sysdCall({'op': 'panic_lock'}, timeout: const Duration(seconds: 30));
  } catch (_) {}
}

/// LAW-00.5: seal [phrase] to this PC and save it next to the open vault.
Future<void> savePhrase(String uuid, String phrase) async {
  await sysdCall({
    'op': 'phrase_save',
    'uuid': uuid,
    'phrase': phrase,
  }, timeout: const Duration(seconds: 60));
}
