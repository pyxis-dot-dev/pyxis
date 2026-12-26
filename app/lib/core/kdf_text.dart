import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/format.dart';

/// Argon2 KDF strength picker text (ported verbatim from `ui/kdftext.js`).
String presetNumbers(FfiPresetView p) {
  final passes = '${p.iterations} pass${p.iterations == 1 ? '' : 'es'}';
  final lanes = '${p.parallelism} lane${p.parallelism == 1 ? '' : 's'}';
  final memory = p.memoryMib >= 1024
      ? '${p.memoryMib ~/ 1024} GiB'
      : '${p.memoryMib} MiB';
  return '$memory memory · $passes · $lanes';
}

String presetLabel(FfiPresetView p, String defaultId) =>
    p.id == defaultId ? '${p.label} (recommended)' : p.label;

const Map<String, String> kPresetHelp = {
  'low':
      'For slow phones or old computers. Each password guess is cheap for an attacker: use a long passphrase.',
  'balanced':
      'Recommended for most devices. A good balance between unlock time and resistance to guessing.',
  'high':
      'Four times the work per guess. Unlocking takes noticeably longer.',
  'paranoid':
      'The maximum. Every device that opens this vault needs 1 GiB of free memory.',
};

String estimateText(int? ms) {
  if (ms == null) {
    return 'Measuring how long unlocking takes on this computer…';
  }
  if (ms < 100) {
    return 'Unlocking takes well under a second on this computer.';
  }
  final seconds = ms / 1000.0;
  final shown =
      seconds < 10 ? seconds.toStringAsFixed(1) : seconds.round().toString();
  return 'Unlocking takes about $shown s on this computer (other devices may be slower).';
}

List<String> presetWarnings(FfiPresetView p) => [
      if (p.warning != null && p.warning!.isNotEmpty) p.warning!,
      if (p.memoryWarning != null && p.memoryWarning!.isNotEmpty)
        p.memoryWarning!,
    ];

/// Password / master key / rekey wording (ported verbatim from `ui/keytext.js`).
const String kRekeyOptionHelp =
    'Changing the password only changes the lock on the master key. The master key itself, '
    'which actually encrypts your files, stays the same. If someone already has an old copy '
    'of your vault\'s small header file AND your old password, they can still get that key. '
    'Rekey makes a brand-new key, so that stops working. Recommended if your old password '
    'may have leaked.';

/// [newMasterKey] says how this vault gets a new master key.
List<String> passwordChanged(String newMasterKey) => [
  'Password changed. Your vault now opens with the new password.',
  'Copies of the vault made before this change (backups, cloud sync history) still open '
      'with the old password, as expected. If your old password may have been exposed, '
      '$newMasterKey: after that, an old copy of the header file plus the old password '
      'can\'t open your vault\'s files any more, including anything you add later.',
];

const String kPasswordChangedAndRekeyed =
    'Password changed and the vault key replaced. Old copies still open with the old password, '
    'but only for the files that were in them; nothing you add from now on can be opened with '
    'an old header + old password.';

const String kPasswordChangedRekeyCancelled =
    'Your password WAS changed. The key replacement was cancelled, so nothing else was changed '
    'and the vault keeps its old master key. You can run Rekey later from Settings.';

String passwordChangedRekeyFailed(String error) =>
    'Your password WAS changed. The key replacement was not completed: $error '
    'You can run Rekey later from Settings.';

({String text, bool short}) rekeySizeHint(FfiVaultSize? size) {
  const slow =
      'It can take several minutes for large vaults; keep Pyxis open until it\'s done.';
  if (size == null) {
    return (
      text: 'It needs about as much free disk space as the vault. $slow',
      short: false,
    );
  }
  final bytes = size.bytes.toInt();
  final files = plural(size.files.toInt(), 'file');
  final buf = StringBuffer(
    'This vault: ${formatSize(bytes)} in $files. Rekey needs about that much free disk space',
  );
  final free = size.freeBytes?.toInt();
  final short = free != null && free < bytes;
  if (free != null) {
    buf.write(' (${formatSize(free)} free now)');
  }
  buf.write('.');
  if (short) {
    buf.write(
      ' That is not enough: free some space first (if it runs out, nothing is changed).',
    );
  }
  return (text: '${buf.toString()} $slow', short: short);
}

String describeRekey(FfiRekeyResult result, {bool afterPasswordChange = false}) {
  if (result.cancelled) {
    return afterPasswordChange
        ? kPasswordChangedRekeyCancelled
        : 'Rekey cancelled. Nothing was changed; the vault keeps its old master key.';
  }
  final count = result.reencrypted.toInt();
  return afterPasswordChange
      ? kPasswordChangedAndRekeyed
      : 'Rekey done: ${plural(count, 'file')} now ${count == 1 ? 'uses' : 'use'} the new master key. '
          'Old copies of the vault still open with the old password, but only for the files '
          'that were in them.';
}

/// Best-effort wipe wording — MUST match `pyxis_core::wipe::LIMITS_WARNING` verbatim.
const String kWipeWarning =
    'On SSDs, journaling or copy-on-write filesystems (btrfs, ZFS, NTFS, ext4 journal), '
    'snapshots, backups, cloud sync and trash folders can keep copies. '
    'For strong protection use full-disk encryption.';

const String kWipeLabel = 'Delete originals after import';

String wipeQuestion(FfiPendingView pending) {
  final n = pending.files.toInt();
  final size = formatSize(pending.bytes.toInt());
  final them = n == 1 ? 'it' : 'all ${formatCount(n)}';
  return 'Encrypt ${plural(n, 'file')} ($size) into the vault, check each copy, '
      'then overwrite and delete $them from your disk? This can\'t be undone.';
}

String plainDeleteQuestion(FfiPendingView pending) {
  final n = pending.files.toInt();
  final size = formatSize(pending.bytes.toInt());
  final them = n == 1 ? 'the original' : 'all ${formatCount(n)} originals';
  return 'Encrypt ${plural(n, 'file')} ($size) into the vault, check each copy, '
      'then ask Android to delete $them? Plain delete is NOT a secure erase.';
}

String describeAdd(FfiAddResult result) {
  final parts = <String>[];
  final wipe = result.wipe;
  final deleted = result.deleted;
  final added = result.added.toInt();

  if (added > 0 || result.cancelled || wipe != null || deleted != null) {
    parts.add('Added ${plural(added, 'file')}.');
  }
  if (result.cancelled) {
    parts.add(
      (wipe != null || deleted != null)
          ? 'Cancelled; the file in progress was not kept, and originals not yet deleted were kept.'
          : 'Cancelled; the file in progress was not kept.',
    );
  }
  final problems = result.problems.map((p) {
    final hint = p.error.hint.isNotEmpty ? ' ${p.error.hint}' : '';
    return '${p.file}: ${p.error.message}$hint';
  });
  final all = [...result.errors, ...problems];
  if (all.isNotEmpty) {
    parts.add('Problems: ${all.join('; ')}');
  }
  if (wipe != null) {
    final wiped = wipe.wiped.toInt();
    final kept = wipe.kept.toInt();
    final reasons = wipe.reasons.isNotEmpty ? ': ${wipe.reasons.join('; ')}.' : '.';
    parts.add('Deleted ${plural(wiped, 'original')} (best-effort wipe); kept $kept$reasons');
    final foldersRemoved = wipe.foldersRemoved.toInt();
    if (foldersRemoved > 0) {
      parts.add('Removed ${plural(foldersRemoved, 'empty folder')}.');
    }
    if (wipe.notes.isNotEmpty) {
      parts.add('Notes: ${wipe.notes.join('; ')}.');
    }
  }
  if (deleted != null) {
    final del = deleted.deleted.toInt();
    final kept = deleted.kept.toInt();
    parts.add('Deleted ${plural(del, 'original')} (plain delete); kept $kept.');
  }
  return parts.join(' ');
}
