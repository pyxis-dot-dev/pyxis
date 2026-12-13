import 'dart:async';
import 'dart:io';

import 'package:pyxis/platform/pyxis_os.dart';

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
  });

  final String device;
  final String uuid;
  final String directory;
  final String filesystem;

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
  });

  final String device;
  final String uuid;
  final String filesystem;
  final List<PyxisOsVault> vaults;

  bool get writable => filesystem == 'vfat' || filesystem == 'exfat';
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
        {
          volumes.add(
            PyxisOsVolume(
              device: device,
              uuid: uuid,
              filesystem: filesystem,
              vaults: await _vaultFolders(device, uuid, filesystem),
            ),
          );
        }
      }
    }
    if (volumes.any((v) => !known.contains(v.uuid)) ||
        DateTime.now().isAfter(deadline)) {
      return volumes;
    }
    await Future<void>.delayed(const Duration(seconds: 1));
  }
}

/// Folders directly under the volume root that hold a regular vault.pxh.
Future<List<PyxisOsVault>> _vaultFolders(
  String device,
  String uuid,
  String filesystem,
) async {
  final root = Directory('/run/pyxis/mounts/$uuid');
  final found = <PyxisOsVault>[];
  try {
    await for (final entry in root.list(followLinks: false)) {
      if (entry is! Directory) continue;
      final name = entry.uri.pathSegments
          .where((s) => s.isNotEmpty)
          .lastOrNull;
      if (name == null || name.startsWith('.')) continue;
      final header = File('${entry.path}/vault.pxh');
      final type = await FileSystemEntity.type(
        header.path,
        followLinks: false,
      );
      if (type != FileSystemEntityType.file) continue;
      found.add(
        PyxisOsVault(
          device: device,
          uuid: uuid,
          directory: Uri.decodeComponent(name),
          filesystem: filesystem,
        ),
      );
    }
  } on FileSystemException {
    return const [];
  }
  found.sort((a, b) => a.directory.compareTo(b.directory));
  return found;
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
