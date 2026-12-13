import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:pyxis/platform/pyxis_os.dart';
import 'package:pyxis/platform/pyxis_os_sticks.dart';

/// pyxisOS (F7): import a vault from one removable medium (read-only mount)
/// into an exposed vault directory on another writable removable medium
/// (`LAW-03.4`) by copying only raw ciphertext (`vault.pxh`, `vault.pxc`).
///
/// Ciphertext is not plaintext (`LAW-00.4`, `LAWS.md`). Nothing here decrypts
/// vault data, touches internal disks, or writes to `/tmp`, `$HOME`, or
/// `/run/pyxis/scratch`.

const String kVaultHeaderFile = 'vault.pxh';
const String kVaultContainerFile = 'vault.pxc';
const String kVaultLockFile = '.pyxis.lock';
const String kVaultImportTempSuffix = '.pxtmp';

/// Fixed mount root where `pyxis-sysd` exposes a single writable vault
/// directory under `LAW-03.4` (`/run/pyxis/vaults/<uuid>`).
const String kPyxisOsVaultsRoot = '/run/pyxis/vaults';

/// `pyxis-core` vault header magic (`PYXH`).
const List<int> kVaultHeaderMagic = <int>[0x50, 0x59, 0x58, 0x48];

/// Upper bound on `vault.pxh` size when reading into memory for verification.
const int kMaxVaultHeaderBytes = 1024 * 1024;

/// Streaming chunk size for ciphertext copy (256 KiB).
const int kVaultCopyChunkBytes = 256 * 1024;

/// Signature matching [sysdCall], injectable in tests.
typedef SysdCaller = Future<Map<String, dynamic>> Function(
  Map<String, Object?> request, {
  Duration timeout,
});

/// Progress callback for ciphertext copy: `(copiedBytes, totalBytes)`.
typedef VaultCopyProgress = void Function(int copiedBytes, int totalBytes);

/// Injectable copy function for controller/widget tests.
typedef VaultCiphertextCopier = Future<VaultCiphertextCopyResult> Function({
  required String sourceDir,
  required String destDir,
  Uint8List? expectedHeader,
  VaultCopyProgress? onProgress,
});

/// Plain-language error for vault import failures. Never embeds passwords,
/// keys, or vault filenames.
class PyxisOsImportError implements Exception {
  const PyxisOsImportError(this.message, {this.code = 'other'});

  final String code;
  final String message;

  @override
  String toString() => message;
}

/// Summary of a verified ciphertext copy.
class VaultCiphertextCopyResult {
  const VaultCiphertextCopyResult({
    required this.headerBytes,
    required this.containerBytes,
  });

  final int headerBytes;
  final int containerBytes;
}

/// Exact Dart mirror of `pyxis-sysd/src/phrase.rs::valid_vault_directory`
/// (Vault Law 11 / `LAW-03.4`): a single relative directory component with no
/// `.`/`..`, path separators, NUL, control, BiDi-override, or zero-width
/// characters, and UTF-8 byte length <= 255.
bool isValidVaultDirectoryName(String name) {
  if (name.isEmpty || name == '.' || name == '..') return false;
  if (utf8.encode(name).length > 255) return false;
  for (final cp in name.runes) {
    if (cp == 0x2F || cp == 0x5C) return false; // '/' or '\'
    if (cp <= 0x1F || (cp >= 0x7F && cp <= 0x9F)) return false; // control
    if (cp == 0x061C || cp == 0x180E || cp == 0xFEFF) return false;
    if (cp >= 0x200B && cp <= 0x200F) return false;
    if (cp >= 0x202A && cp <= 0x202E) return false;
    if (cp >= 0x2060 && cp <= 0x2069) return false;
  }
  return true;
}

/// Removable volumes that can receive an import of [source]: must be on the
/// `LAW-03.4` write allowlist (`vfat` or `exfat`) and distinct from [source]'s
/// volume. Only volumes returned by `pyxis-sysd` (`devices_list`/`device_mount`,
/// removable media only) are ever passed here.
List<PyxisOsVolume> writableImportTargets(
  PyxisOsVault source,
  List<PyxisOsVolume> volumes,
) {
  return [
    for (final v in volumes)
      if (v.writable && v.uuid != source.uuid && v.device != source.device) v,
  ];
}

/// Ends an active `LAW-03.4` write exposure via `pyxis-sysd`.
Future<void> releaseVaultExposure(
  String uuid, {
  SysdCaller? call,
}) async {
  final invoke = call ?? sysdCall;
  await invoke(
    {'op': 'vault_release', 'uuid': uuid},
    timeout: const Duration(seconds: 30),
  );
}

String _joinPath(String dir, String child) {
  if (dir.endsWith(Platform.pathSeparator)) {
    return '$dir$child';
  }
  return '$dir${Platform.pathSeparator}$child';
}

String _baseName(String path) {
  final sep = Platform.pathSeparator;
  final trimmed = path.endsWith(sep) ? path.substring(0, path.length - 1) : path;
  final idx = trimmed.lastIndexOf(sep);
  return idx < 0 ? trimmed : trimmed.substring(idx + 1);
}

bool _bytesEqual(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

bool _hasHeaderMagic(Uint8List bytes) {
  if (bytes.length < kVaultHeaderMagic.length) return false;
  for (var i = 0; i < kVaultHeaderMagic.length; i++) {
    if (bytes[i] != kVaultHeaderMagic[i]) return false;
  }
  return true;
}

String _randomHex16() {
  final rng = Random.secure();
  final buf = StringBuffer();
  for (var i = 0; i < 8; i++) {
    buf.write(rng.nextInt(256).toRadixString(16).padLeft(2, '0'));
  }
  return buf.toString();
}

Future<void> _requireRealDirectory(String path, String errorMessage) async {
  final type = await FileSystemEntity.type(path, followLinks: false);
  if (type != FileSystemEntityType.directory) {
    throw PyxisOsImportError(errorMessage, code: 'invalid-input');
  }
}

Future<void> _requireRegularFile(String path) async {
  final type = await FileSystemEntity.type(path, followLinks: false);
  if (type == FileSystemEntityType.link) {
    throw const PyxisOsImportError(
      'Refused to copy a symbolic link instead of a regular vault file.',
      code: 'invalid-input',
    );
  }
  if (type == FileSystemEntityType.notFound) {
    throw const PyxisOsImportError(
      'The source vault is missing a required vault file.',
      code: 'not-found',
    );
  }
  if (type != FileSystemEntityType.file) {
    throw const PyxisOsImportError(
      'Refused to copy a non-regular file from the source vault.',
      code: 'invalid-input',
    );
  }
}

/// Reads a regular, non-symlink header file up to [kMaxVaultHeaderBytes].
Future<Uint8List> _readBoundedRegularFile(String path) async {
  await _requireRegularFile(path);
  RandomAccessFile? raf;
  try {
    raf = await File(path).open(mode: FileMode.read);
    final length = await raf.length();
    if (length < kVaultHeaderMagic.length || length > kMaxVaultHeaderBytes) {
      throw const PyxisOsImportError(
        'The vault header has an unexpected size.',
        code: 'not-a-vault',
      );
    }
    final bytes = Uint8List(length);
    var offset = 0;
    while (offset < length) {
      final read = await raf.readInto(bytes, offset, length);
      if (read <= 0) {
        throw const PyxisOsImportError(
          'Could not read the complete vault header.',
          code: 'damaged',
        );
      }
      offset += read;
    }
    return bytes;
  } on PyxisOsImportError {
    rethrow;
  } on FileSystemException {
    throw const PyxisOsImportError(
      'Could not read the vault header.',
      code: 'other',
    );
  } finally {
    try {
      await raf?.close();
    } catch (_) {}
  }
}

/// Validates [sourceDir] and reads its `vault.pxh` header bytes without
/// following symlinks. Also verifies that `vault.pxc` exists and is a regular
/// non-symlink file so invalid sources are refused before touching `pyxis-sysd`.
Future<Uint8List> readRegularSourceHeader(String sourceDir) async {
  await _requireRealDirectory(
    sourceDir,
    'The source vault folder is not a regular directory.',
  );
  final headerPath = _joinPath(sourceDir, kVaultHeaderFile);
  final containerPath = _joinPath(sourceDir, kVaultContainerFile);
  await _requireRegularFile(headerPath);
  await _requireRegularFile(containerPath);

  final headerBytes = await _readBoundedRegularFile(headerPath);
  if (!_hasHeaderMagic(headerBytes)) {
    throw const PyxisOsImportError(
      'The source folder does not hold a valid Pyxis vault header.',
      code: 'not-a-vault',
    );
  }
  return headerBytes;
}

/// Removes partial files created during an import inside [destDir].
///
/// Only deletes regular, non-symlink files matching `vault.pxh`, `vault.pxc`,
/// `.pyxis.lock`, or `*.pxtmp`. Best-effort: never throws.
Future<void> cleanupImportedVaultContents(String destDir) async {
  try {
    final dirType = await FileSystemEntity.type(destDir, followLinks: false);
    if (dirType != FileSystemEntityType.directory) return;
    await for (final entity in Directory(destDir).list(followLinks: false)) {
      final name = _baseName(entity.path);
      final removable =
          name == kVaultHeaderFile ||
          name == kVaultContainerFile ||
          name == kVaultLockFile ||
          name.endsWith(kVaultImportTempSuffix);
      if (!removable) continue;
      try {
        final type = await FileSystemEntity.type(
          entity.path,
          followLinks: false,
        );
        if (type == FileSystemEntityType.file) {
          await File(entity.path).delete();
        }
      } catch (_) {}
    }
  } catch (_) {}
}

/// Copies a single regular file from [srcPath] into [destDir] under [fileName]
/// via a randomized temporary file inside [destDir], `flush()` (`fsync`), and
/// atomic rename. Returns the exact number of bytes written.
Future<int> _copySingleRegularFile({
  required String srcPath,
  required String destDir,
  required String fileName,
  required int progressBase,
  required int totalBytes,
  VaultCopyProgress? onProgress,
}) async {
  await _requireRegularFile(srcPath);

  final finalPath = _joinPath(destDir, fileName);
  final finalType = await FileSystemEntity.type(finalPath, followLinks: false);
  if (finalType != FileSystemEntityType.notFound) {
    throw const PyxisOsImportError(
      'The target vault folder already contains vault files.',
      code: 'already-exists',
    );
  }

  final tmpPath = _joinPath(
    destDir,
    '.$fileName.${_randomHex16()}$kVaultImportTempSuffix',
  );
  final tmpType = await FileSystemEntity.type(tmpPath, followLinks: false);
  if (tmpType != FileSystemEntityType.notFound) {
    throw const PyxisOsImportError(
      'Could not prepare a temporary file in the target folder.',
      code: 'already-exists',
    );
  }

  RandomAccessFile? src;
  RandomAccessFile? dst;
  var renamed = false;
  var written = 0;

  try {
    src = await File(srcPath).open(mode: FileMode.read);
    final expectedSize = await src.length();
    dst = await File(tmpPath).open(mode: FileMode.writeOnly);

    final buffer = Uint8List(kVaultCopyChunkBytes);
    while (true) {
      final n = await src.readInto(buffer);
      if (n <= 0) break;
      await dst.writeFrom(buffer, 0, n);
      written += n;
      onProgress?.call(progressBase + written, totalBytes);
    }

    if (written != expectedSize) {
      throw const PyxisOsImportError(
        'The copied vault file size did not match the source file.',
        code: 'damaged',
      );
    }

    // Flush to storage (`fsync`) before closing and renaming into place.
    await dst.flush();
    await dst.close();
    dst = null;
    await src.close();
    src = null;

    final postTmpType = await FileSystemEntity.type(
      tmpPath,
      followLinks: false,
    );
    if (postTmpType != FileSystemEntityType.file) {
      throw const PyxisOsImportError(
        'The temporary vault file disappeared before completion.',
        code: 'damaged',
      );
    }
    final preRenameFinalType = await FileSystemEntity.type(
      finalPath,
      followLinks: false,
    );
    if (preRenameFinalType != FileSystemEntityType.notFound) {
      throw const PyxisOsImportError(
        'The target vault folder already contains vault files.',
        code: 'already-exists',
      );
    }

    await File(tmpPath).rename(finalPath);
    renamed = true;
    return written;
  } on PyxisOsImportError {
    rethrow;
  } on FileSystemException catch (e) {
    final errno = e.osError?.errorCode;
    // ENOSPC (28) / EDQUOT (122) on Linux.
    if (errno == 28 || errno == 122) {
      throw const PyxisOsImportError(
        'The target USB stick does not have enough free space for this vault.',
        code: 'disk-full',
      );
    }
    throw const PyxisOsImportError(
      'Could not copy the vault files to the target USB stick.',
      code: 'other',
    );
  } finally {
    try {
      await dst?.close();
    } catch (_) {}
    try {
      await src?.close();
    } catch (_) {}
    if (!renamed) {
      try {
        final t = await FileSystemEntity.type(tmpPath, followLinks: false);
        if (t == FileSystemEntityType.file) {
          await File(tmpPath).delete();
        }
      } catch (_) {}
    }
  }
}

/// Copies ONLY the ciphertext files `vault.pxh` and `vault.pxc` from
/// [sourceDir] into the empty exposed directory [destDir].
///
/// Enforces:
/// - [sourceDir] and [destDir] are real directories (never symlinks);
/// - [destDir] starts empty;
/// - `vault.pxh` and `vault.pxc` are regular files (never symlinks or special
///   files); all other files/directories in [sourceDir] (such as `.pyxis.lock`
///   and `pyxisos-phrase/`) are ignored;
/// - each file is written to a temp name inside [destDir], flushed (`fsync`),
///   and renamed into place;
/// - after copy, the destination `vault.pxh` is verified byte-for-byte against
///   [expectedHeader] (if provided) and the source header, and both copied file
///   sizes are verified against the source sizes;
/// - on any failure, partial files written inside [destDir] are removed before
///   rethrowing.
Future<VaultCiphertextCopyResult> copyVaultCiphertext({
  required String sourceDir,
  required String destDir,
  Uint8List? expectedHeader,
  VaultCopyProgress? onProgress,
  @visibleForTesting Future<void> Function(String destDir)? debugAfterContainerCopy,
  @visibleForTesting Future<void> Function(String destDir)? debugBeforeVerify,
}) async {
  await _requireRealDirectory(
    sourceDir,
    'The source vault folder is not a regular directory.',
  );
  await _requireRealDirectory(
    destDir,
    'The target vault folder is not a regular directory.',
  );

  // Refuse non-empty destinations before touching anything so pre-existing
  // files are never overwritten or deleted on rollback.
  try {
    final existing = await Directory(destDir).list(followLinks: false).toList();
    if (existing.isNotEmpty) {
      throw const PyxisOsImportError(
        'The target vault folder must be empty before importing.',
        code: 'already-exists',
      );
    }
  } on PyxisOsImportError {
    rethrow;
  } on FileSystemException {
    throw const PyxisOsImportError(
      'Could not inspect the target vault folder.',
      code: 'other',
    );
  }

  final srcHeaderPath = _joinPath(sourceDir, kVaultHeaderFile);
  final srcContainerPath = _joinPath(sourceDir, kVaultContainerFile);
  final dstHeaderPath = _joinPath(destDir, kVaultHeaderFile);
  final dstContainerPath = _joinPath(destDir, kVaultContainerFile);

  final sourceHeader = await readRegularSourceHeader(sourceDir);
  if (expectedHeader != null && !_bytesEqual(sourceHeader, expectedHeader)) {
    throw const PyxisOsImportError(
      'The source vault header changed after verification. Try importing again.',
      code: 'vault-changed',
    );
  }

  int sourceContainerSize;
  RandomAccessFile? probe;
  try {
    await _requireRegularFile(srcContainerPath);
    probe = await File(srcContainerPath).open(mode: FileMode.read);
    sourceContainerSize = await probe.length();
  } on PyxisOsImportError {
    rethrow;
  } on FileSystemException {
    throw const PyxisOsImportError(
      'Could not inspect the source vault container.',
      code: 'other',
    );
  } finally {
    try {
      await probe?.close();
    } catch (_) {}
  }

  if (sourceContainerSize <= 0) {
    throw const PyxisOsImportError(
      'The source vault container is empty or damaged.',
      code: 'damaged',
    );
  }

  final totalBytes = sourceContainerSize + sourceHeader.length;
  onProgress?.call(0, totalBytes);

  try {
    // Copy the container first and the header second.
    final copiedContainerBytes = await _copySingleRegularFile(
      srcPath: srcContainerPath,
      destDir: destDir,
      fileName: kVaultContainerFile,
      progressBase: 0,
      totalBytes: totalBytes,
      onProgress: onProgress,
    );

    if (debugAfterContainerCopy != null) {
      await debugAfterContainerCopy(destDir);
    }

    final copiedHeaderBytes = await _copySingleRegularFile(
      srcPath: srcHeaderPath,
      destDir: destDir,
      fileName: kVaultHeaderFile,
      progressBase: copiedContainerBytes,
      totalBytes: totalBytes,
      onProgress: onProgress,
    );

    if (debugBeforeVerify != null) {
      await debugBeforeVerify(destDir);
    }

    // Verify copied header byte-for-byte and verify both file sizes.
    final copiedHeader = await _readBoundedRegularFile(dstHeaderPath);
    final headerBaseline = expectedHeader ?? sourceHeader;
    if (!_bytesEqual(copiedHeader, headerBaseline) ||
        copiedHeader.length != sourceHeader.length ||
        copiedHeaderBytes != sourceHeader.length) {
      throw const PyxisOsImportError(
        'The copied vault header did not match the verified vault.',
        code: 'vault-changed',
      );
    }

    await _requireRegularFile(dstContainerPath);
    RandomAccessFile? verifyDst;
    int actualDstContainerSize;
    try {
      verifyDst = await File(dstContainerPath).open(mode: FileMode.read);
      actualDstContainerSize = await verifyDst.length();
    } on FileSystemException {
      throw const PyxisOsImportError(
        'Could not verify the copied vault container.',
        code: 'damaged',
      );
    } finally {
      try {
        await verifyDst?.close();
      } catch (_) {}
    }

    if (actualDstContainerSize != sourceContainerSize ||
        copiedContainerBytes != sourceContainerSize) {
      throw const PyxisOsImportError(
        'The copied vault container size did not match the source vault.',
        code: 'damaged',
      );
    }

    // Confirm nothing besides vault.pxh and vault.pxc sits in destDir.
    final destEntries = await Directory(destDir).list(followLinks: false).toList();
    final names = {for (final e in destEntries) _baseName(e.path)};
    if (names.length != 2 ||
        !names.contains(kVaultHeaderFile) ||
        !names.contains(kVaultContainerFile)) {
      throw const PyxisOsImportError(
        'Unexpected files were found in the imported vault folder.',
        code: 'damaged',
      );
    }

    return VaultCiphertextCopyResult(
      headerBytes: copiedHeader.length,
      containerBytes: actualDstContainerSize,
    );
  } catch (e) {
    await cleanupImportedVaultContents(destDir);
    if (e is PyxisOsImportError) rethrow;
    throw const PyxisOsImportError(
      'Importing the vault failed and partial files were removed.',
      code: 'other',
    );
  }
}
