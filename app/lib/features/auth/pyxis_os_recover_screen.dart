import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/pyxis_os_screens.dart';
import 'package:pyxis/platform/pyxis_os.dart';
import 'package:pyxis/platform/pyxis_os_import.dart';
import 'package:pyxis/platform/pyxis_os_sticks.dart';

/// Required plain-language reminder shown after recovery finishes (F8 / C4).
const String kRecoverNotCopiedNotice =
    'The phrase for this PC, any recovery key and any keyfile were not copied. '
    'Set the phrase again (Ctrl+K, Phrase for this PC).';

/// Signature for listing existing entry names on a mounted volume root.
typedef VolumeFolderLister = Future<Iterable<String>> Function(String uuid);

String _entryBaseName(String path) {
  final sep = Platform.pathSeparator;
  final trimmed = path.endsWith(sep) ? path.substring(0, path.length - 1) : path;
  final idx = trimmed.lastIndexOf(sep);
  return idx < 0 ? trimmed : trimmed.substring(idx + 1);
}

/// Lists all direct entry names (folders and files) under the read-only mount
/// `/run/pyxis/mounts/<uuid>`. Read-only inspection only; returns empty if
/// unavailable.
Future<Set<String>> listVolumeFolderNames(String uuid) async {
  final root = Directory('/run/pyxis/mounts/$uuid');
  final names = <String>{};
  try {
    await for (final entity in root.list(followLinks: false)) {
      final name = _entryBaseName(entity.path);
      if (name.isNotEmpty) {
        names.add(name);
      }
    }
  } on FileSystemException {
    return const {};
  }
  return names;
}

/// Picks a free, valid folder name on the same stick for a recovered copy of
/// [oldName], avoiding [oldName] itself and every name in [existingNames]
/// (matched case-insensitively for FAT32/exFAT).
///
/// The returned name always satisfies [isValidVaultDirectoryName].
String suggestRecoveredVaultName(
  String oldName,
  Iterable<String> existingNames,
) {
  final takenLower = <String>{
    oldName.trim().toLowerCase(),
    for (final name in existingNames) name.trim().toLowerCase(),
  };

  final rawBase = oldName.trim();
  final safeBase = isValidVaultDirectoryName(rawBase) ? rawBase : 'Vault';

  String fitWithSuffix(String base, String suffix) {
    final suffixBytes = utf8.encode(suffix).length;
    final maxBaseBytes = 255 - suffixBytes;
    final buf = StringBuffer();
    var usedBytes = 0;
    for (final rune in base.runes) {
      final ch = String.fromCharCode(rune);
      final chBytes = utf8.encode(ch).length;
      if (usedBytes + chBytes > maxBaseBytes) break;
      buf.write(ch);
      usedBytes += chBytes;
    }
    var trimmed = buf.toString().trimRight();
    if (trimmed.isEmpty) trimmed = 'Vault';
    final candidate = '$trimmed$suffix';
    return isValidVaultDirectoryName(candidate) ? candidate : 'Vault$suffix';
  }

  final first = fitWithSuffix(safeBase, ' recovered');
  if (!takenLower.contains(first.toLowerCase())) {
    return first;
  }

  for (var n = 2; n < 10000; n++) {
    final candidate = fitWithSuffix(safeBase, ' recovered $n');
    if (!takenLower.contains(candidate.toLowerCase())) {
      return candidate;
    }
  }
  return fitWithSuffix(
    'Vault',
    ' recovered ${DateTime.now().millisecondsSinceEpoch}',
  );
}

/// Writable removable volumes that can receive a recovered copy of [source]
/// (F8 Options A and B):
/// - the source stick itself first (Option A), when its filesystem is on the
///   `LAW-03.4` write allowlist (`vfat` or `exfat`);
/// - followed by every other mounted volume accepted by F7's
///   [writableImportTargets] filter (writable FAT32/exFAT, distinct from the
///   source stick, never the boot medium or internal storage).
List<PyxisOsVolume> writableRecoverTargets(
  PyxisOsVault source,
  List<PyxisOsVolume> volumes,
) {
  final result = <PyxisOsVolume>[];
  final seenUuids = <String>{};
  final seenDevices = <String>{};

  if (source.writable) {
    PyxisOsVolume? sourceVol;
    for (final v in volumes) {
      if (v.writable && (v.uuid == source.uuid || v.device == source.device)) {
        sourceVol = v;
        break;
      }
    }
    final primary =
        sourceVol ??
        PyxisOsVolume(
          device: source.device,
          uuid: source.uuid,
          filesystem: source.filesystem,
          vaults: [source],
        );
    result.add(primary);
    seenUuids.add(primary.uuid);
    seenDevices.add(primary.device);
  }

  for (final other in writableImportTargets(source, volumes)) {
    if (seenUuids.add(other.uuid) && seenDevices.add(other.device)) {
      result.add(other);
    }
  }
  return result;
}

/// Opens [PyxisOsRecoverScreen] to recover a degraded vault [source] into a
/// new folder on the same stick (Option A) or another writable stick (Option B).
Future<void> openPyxisOsRecoverScreen(
  BuildContext context, {
  required PyxisAppController controller,
  required PyxisOsVault source,
  List<PyxisOsVolume>? volumes,
  @visibleForTesting Iterable<String>? existingFolders,
  @visibleForTesting VolumeFolderLister? listVolumeFolders,
  @visibleForTesting Future<List<PyxisOsVolume>> Function()? loadVolumes,
  @visibleForTesting String? sourcePathOverride,
  @visibleForTesting String? vaultRootOverride,
  @visibleForTesting SysdCaller? sysd,
}) {
  return Navigator.of(context).push<void>(
    MaterialPageRoute<void>(
      builder: (_) => PyxisOsRecoverScreen(
        controller: controller,
        source: source,
        volumes: volumes,
        existingFolders: existingFolders,
        listVolumeFolders: listVolumeFolders,
        loadVolumes: loadVolumes,
        sourcePathOverride: sourcePathOverride,
        vaultRootOverride: vaultRootOverride,
        sysd: sysd,
      ),
    ),
  );
}

/// F8 Options A & B screen: recover a degraded vault on a USB stick into a new
/// folder on the same stick or onto another writable stick, leaving the
/// damaged original untouched.
class PyxisOsRecoverScreen extends StatefulWidget {
  const PyxisOsRecoverScreen({
    super.key,
    required this.controller,
    required this.source,
    this.volumes,
    @visibleForTesting this.existingFolders,
    @visibleForTesting this.listVolumeFolders,
    @visibleForTesting this.loadVolumes,
    @visibleForTesting this.loadPhrase,
    @visibleForTesting this.sourcePathOverride,
    @visibleForTesting this.vaultRootOverride,
    @visibleForTesting this.sysd,
  });

  final PyxisAppController controller;
  final PyxisOsVault source;

  /// Optional list of currently mounted removable volumes. When omitted, the
  /// screen starts from [PyxisAppController.osVolumes] and refreshes from
  /// `pyxis-sysd` on pyxisOS.
  final List<PyxisOsVolume>? volumes;

  /// Optional pre-populated existing folder names on the source volume (for
  /// tests).
  @visibleForTesting
  final Iterable<String>? existingFolders;

  /// Optional async lister for existing names on any target volume (for tests).
  @visibleForTesting
  final VolumeFolderLister? listVolumeFolders;

  /// Optional async loader for mounted removable volumes (for tests).
  @visibleForTesting
  final Future<List<PyxisOsVolume>> Function()? loadVolumes;

  @visibleForTesting
  final Future<PhraseResult> Function(PyxisOsVault vault)? loadPhrase;

  @visibleForTesting
  final String? sourcePathOverride;

  @visibleForTesting
  final String? vaultRootOverride;

  @visibleForTesting
  final SysdCaller? sysd;

  @override
  State<PyxisOsRecoverScreen> createState() => _PyxisOsRecoverScreenState();
}

class _PyxisOsRecoverScreenState extends State<PyxisOsRecoverScreen> {
  late final TextEditingController _nameCtrl;
  final TextEditingController _passwordCtrl = TextEditingController();
  final FocusNode _targetFocus = FocusNode(debugLabel: 'recover target stick');
  final FocusNode _nameFocus = FocusNode(debugLabel: 'recover folder name');
  final FocusNode _passwordFocus = FocusNode(debugLabel: 'recover password');
  final FocusNode _doneFocus = FocusNode(debugLabel: 'recover done');

  late List<PyxisOsVolume> _targets;
  String? _selectedTargetUuid;
  final Map<String, Set<String>> _existingLowerByUuid = {};
  final Set<String> _loadedFolderUuids = {};
  bool _userEditedName = false;
  bool _obscure = true;
  bool _includePartial = false;
  String? _nameError;
  String? _localError;
  FfiSalvageView? _summary;
  String? _recoveredFolderName;
  bool _recoveredSameVolume = true;
  String? _recoveredTargetLabel;

  /// From the start screen, where no unlock screen showed the phrase before
  /// this password field (LAW-04.6).
  late final bool _fromStart;
  PhraseResult? _phrase;
  bool _phraseRequested = false;

  PyxisOsVolume? get _selectedTarget {
    if (_targets.isEmpty) return null;
    final uuid = _selectedTargetUuid;
    if (uuid != null) {
      for (final target in _targets) {
        if (target.uuid == uuid) return target;
      }
    }
    return _targets.first;
  }

  bool get _hasTarget => _selectedTarget != null;

  bool get _isSameVolume {
    final target = _selectedTarget;
    if (target == null) return true;
    return target.uuid == widget.source.uuid ||
        target.device == widget.source.device;
  }

  bool get _showTargetSelector =>
      _targets.length > 1 || (_selectedTarget != null && !_isSameVolume);

  String _targetLabel(PyxisOsVolume volume) {
    final fs = volume.filesystem.isEmpty
        ? 'USB'
        : volume.filesystem.toUpperCase();
    final isSource =
        volume.uuid == widget.source.uuid ||
        volume.device == widget.source.device;
    if (isSource) {
      return 'This stick ($fs · ${volume.uuid})';
    }
    return 'Other USB stick ($fs · ${volume.uuid})';
  }

  void _seedExistingFor(PyxisOsVolume volume) {
    final set = _existingLowerByUuid.putIfAbsent(volume.uuid, () => <String>{});
    for (final folder in volume.folderNames) {
      set.add(folder.trim().toLowerCase());
    }
    if (volume.uuid == widget.source.uuid) {
      set.add(widget.source.directory.trim().toLowerCase());
      if (widget.existingFolders != null) {
        for (final name in widget.existingFolders!) {
          set.add(name.trim().toLowerCase());
        }
      }
    }
  }

  Set<String> _existingLowerFor(PyxisOsVolume target) {
    _seedExistingFor(target);
    return _existingLowerByUuid[target.uuid]!;
  }

  void _syncSuggestedNameFor(PyxisOsVolume target, {bool force = false}) {
    if (_userEditedName) return;
    final existing = _existingLowerFor(target);
    final current = _nameCtrl.text.trim();
    if (force ||
        current.isEmpty ||
        !isValidVaultDirectoryName(current) ||
        existing.contains(current.toLowerCase())) {
      final next = suggestRecoveredVaultName(widget.source.directory, existing);
      _nameCtrl.value = TextEditingValue(
        text: next,
        selection: TextSelection.collapsed(offset: next.length),
      );
    }
  }

  void _loadFoldersForTarget(PyxisOsVolume target) {
    if (_loadedFolderUuids.contains(target.uuid)) return;
    final lister =
        widget.listVolumeFolders ??
        (target.uuid == widget.source.uuid && widget.existingFolders != null
            ? null
            : listVolumeFolderNames);
    if (lister == null) return;
    _loadedFolderUuids.add(target.uuid);
    unawaited(
      lister(target.uuid).then((names) {
        if (!mounted) return;
        final set = _existingLowerFor(target);
        for (final name in names) {
          set.add(name.trim().toLowerCase());
        }
        if (_selectedTarget?.uuid == target.uuid) {
          setState(() {
            _syncSuggestedNameFor(target);
          });
        }
      }).catchError((Object _) {
        // Best-effort listing; sysd enforces uniqueness on vault_expose.
      }),
    );
  }

  void _selectTarget(String uuid) {
    PyxisOsVolume? chosen;
    for (final target in _targets) {
      if (target.uuid == uuid) {
        chosen = target;
        break;
      }
    }
    if (chosen == null) return;
    setState(() {
      _selectedTargetUuid = chosen!.uuid;
      _nameError = null;
      _localError = null;
      _syncSuggestedNameFor(chosen, force: true);
    });
    _loadFoldersForTarget(chosen);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && _nameFocus.canRequestFocus) {
        _nameFocus.requestFocus();
      }
    });
  }

  void _replaceTargets(List<PyxisOsVolume> nextTargets) {
    final hadTarget = _hasTarget;
    for (final v in nextTargets) {
      _seedExistingFor(v);
    }
    final prevUuid = _selectedTargetUuid;
    final stillValid =
        prevUuid != null && nextTargets.any((v) => v.uuid == prevUuid);
    final nextUuid = stillValid ? prevUuid : nextTargets.firstOrNull?.uuid;
    final targetChanged = nextUuid != prevUuid;
    setState(() {
      _targets = nextTargets;
      _selectedTargetUuid = nextUuid;
      if (targetChanged && _selectedTarget != null) {
        _nameError = null;
        _localError = null;
        _syncSuggestedNameFor(_selectedTarget!, force: true);
      }
    });
    final active = _selectedTarget;
    if (active != null && targetChanged) {
      _loadFoldersForTarget(active);
    }
    if (!hadTarget && _hasTarget) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted && _nameFocus.canRequestFocus) {
          _nameFocus.requestFocus();
        }
      });
    }
  }

  @override
  void initState() {
    super.initState();
    _fromStart = widget.controller.vaultInfo == null;
    final phraseLoader = widget.loadPhrase ?? (isPyxisOs ? showPhrase : null);
    if (_fromStart && phraseLoader != null) {
      _phraseRequested = true;
      unawaited(
        phraseLoader(widget.source).then((result) {
          if (mounted) setState(() => _phrase = result);
        }),
      );
    }
    final initialVolumes = widget.volumes ?? widget.controller.osVolumes;
    _targets = writableRecoverTargets(widget.source, initialVolumes);
    for (final volume in _targets) {
      _seedExistingFor(volume);
    }
    _selectedTargetUuid = _targets.isNotEmpty ? _targets.first.uuid : null;

    final initialTarget = _selectedTarget;
    final initialExisting = initialTarget != null
        ? _existingLowerFor(initialTarget)
        : <String>[widget.source.directory, ...?widget.existingFolders];
    _nameCtrl = TextEditingController(
      text: suggestRecoveredVaultName(widget.source.directory, initialExisting),
    );

    if (initialTarget != null) {
      _loadFoldersForTarget(initialTarget);
    }

    final volumeLoader =
        widget.loadVolumes ??
        (widget.volumes == null && kPyxisOs ? listMountedVolumes : null);
    if (volumeLoader != null) {
      unawaited(
        volumeLoader().then((loaded) {
          if (!mounted) return;
          widget.controller.osVolumes = List<PyxisOsVolume>.unmodifiable(
            loaded,
          );
          _replaceTargets(writableRecoverTargets(widget.source, loaded));
        }).catchError((Object _) {
          if (!mounted) return;
          // Live mount refresh failed: drop any stale cached second sticks
          // and offer only the source stick (Option A) if it is writable.
          _replaceTargets(writableRecoverTargets(widget.source, const []));
        }),
      );
    }
  }

  @override
  void dispose() {
    _passwordCtrl.clear();
    _passwordCtrl.dispose();
    _nameCtrl.dispose();
    _targetFocus.dispose();
    _nameFocus.dispose();
    _passwordFocus.dispose();
    _doneFocus.dispose();
    super.dispose();
  }

  bool _validateNameOnly() {
    final target = _selectedTarget;
    if (target == null) return false;
    final name = _nameCtrl.text.trim();
    if (name.isEmpty) {
      setState(() => _nameError = 'Type a new folder name.');
      _nameFocus.requestFocus();
      return false;
    }
    if (!isValidVaultDirectoryName(name)) {
      setState(
        () => _nameError =
            'Use a single folder name without slashes or hidden characters.',
      );
      _nameFocus.requestFocus();
      return false;
    }
    if (_isSameVolume &&
        name.toLowerCase() == widget.source.directory.toLowerCase()) {
      setState(
        () => _nameError =
            'Choose a new folder name different from the damaged vault.',
      );
      _nameFocus.requestFocus();
      return false;
    }
    if (_existingLowerFor(target).contains(name.toLowerCase())) {
      setState(
        () => _nameError = _isSameVolume
            ? 'That folder name already exists on this stick.'
            : 'That folder name already exists on the chosen stick.',
      );
      _nameFocus.requestFocus();
      return false;
    }
    if (_nameError != null) {
      setState(() => _nameError = null);
    }
    return true;
  }

  Future<void> _submit() async {
    final targetVolume = _selectedTarget;
    if (widget.controller.busy || targetVolume == null || _summary != null) {
      return;
    }
    if (!_validateNameOnly()) {
      _passwordCtrl.clear();
      return;
    }
    final password = _passwordCtrl.text;
    _passwordCtrl.clear();
    if (password.isEmpty) {
      setState(() => _localError = 'Type the vault password.');
      _passwordFocus.requestFocus();
      return;
    }
    setState(() => _localError = null);

    final targetName = _nameCtrl.text.trim();
    final sameVolume = _isSameVolume;
    final targetLabel = _targetLabel(targetVolume);

    final report = await widget.controller.recoverOsVault(
      source: widget.source,
      targetVolume: targetVolume,
      targetName: targetName,
      sourcePassword: password,
      destPassword: password,
      includePartial: _includePartial,
      sourcePathOverride: widget.sourcePathOverride,
      vaultRootOverride: widget.vaultRootOverride,
      sysd: widget.sysd,
    );
    if (!mounted) return;
    _passwordCtrl.clear();

    if (report != null) {
      setState(() {
        _summary = report;
        _recoveredFolderName = targetName;
        _recoveredSameVolume = sameVolume;
        _recoveredTargetLabel = targetLabel;
      });
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted && _doneFocus.canRequestFocus) {
          _doneFocus.requestFocus();
        }
      });
      return;
    }

    // From the start screen a wrong password changed nothing: ask again.
    final retry =
        _fromStart && widget.controller.error?.code == 'wrong-password';
    if (widget.controller.screen == AppScreen.start && !retry) {
      if (Navigator.of(context).canPop()) {
        Navigator.of(context).pop();
      }
      return;
    }

    if (widget.controller.error?.code == 'invalid-input' ||
        widget.controller.error?.code == 'wrong-password') {
      _passwordFocus.requestFocus();
    }
  }

  void _cancel() {
    if (widget.controller.busy) return;
    widget.controller.clearError();
    if (Navigator.of(context).canPop()) {
      Navigator.of(context).pop();
    }
  }

  void _closeSummary() {
    if (widget.controller.busy) return;
    if (Navigator.of(context).canPop()) {
      Navigator.of(context).pop();
    }
  }

  void _onEscape() {
    if (widget.controller.busy) return;
    if (_summary != null) {
      _closeSummary();
    } else {
      _cancel();
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return ListenableBuilder(
      listenable: widget.controller,
      builder: (context, _) {
        final c = widget.controller;
        final busy = c.busy;
        final progress = c.progress;
        final summary = _summary;
        final fsLabel = widget.source.filesystem.isEmpty
            ? 'read-only'
            : widget.source.filesystem;

        return PopScope(
          canPop: !busy,
          child: CallbackShortcuts(
            bindings: {
              const SingleActivator(LogicalKeyboardKey.escape): _onEscape,
            },
            child: Scaffold(
              appBar: AppBar(
                leading: IconButton(
                  icon: const PyxisIcon('arrow-left', size: 20),
                  tooltip: 'Back',
                  onPressed: busy
                      ? null
                      : (summary != null ? _closeSummary : _cancel),
                ),
                title: Text(
                  summary != null ? 'Vault recovered' : 'Recover this vault',
                ),
              ),
              body: Center(
                child: SingleChildScrollView(
                  padding: const EdgeInsets.all(24),
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 440),
                    child: summary != null
                        ? _buildSummary(p, summary)
                        : _buildForm(p, c, busy, progress, fsLabel),
                  ),
                ),
              ),
            ),
          ),
        );
      },
    );
  }

  Widget _buildForm(
    PyxisPalette p,
    PyxisAppController c,
    bool busy,
    ProgressState? progress,
    String fsLabel,
  ) {
    final hasTarget = _hasTarget;
    final editable = !busy && hasTarget;
    final selectedTarget = _selectedTarget;
    final sameVolume = _isSameVolume;
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const BootTrustNotice(),
        if (_phraseRequested) PhraseNotice(result: _phrase),
        Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: p.panel,
            border: Border.all(color: p.line),
            borderRadius: BorderRadius.circular(8),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'Damaged vault: ${widget.source.directory}',
                style: TextStyle(
                  color: p.text,
                  fontWeight: FontWeight.w600,
                  fontSize: 14,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                sameVolume
                    ? 'Your files are copied into a new folder on this stick. '
                          'The damaged folder is left as it is. '
                          'You need free space for a second copy.'
                    : 'Your files are copied into a new folder on the chosen '
                          'USB stick. The damaged folder on the original stick '
                          'is left as it is.',
                style: TextStyle(color: p.muted, fontSize: 12.5),
              ),
            ],
          ),
        ),
        if (!hasTarget) ...[
          const SizedBox(height: 14),
          Container(
            key: const Key('recover-readonly-warning'),
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: p.warning.withValues(alpha: 0.14),
              border: Border.all(color: p.warning.withValues(alpha: 0.45)),
              borderRadius: BorderRadius.circular(8),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'This stick is read-only ($fsLabel)',
                  style: TextStyle(
                    color: p.warning,
                    fontWeight: FontWeight.w700,
                    fontSize: 13,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  'Recovery needs a FAT32/exFAT stick. '
                  'This stick cannot be written to and no other FAT32/exFAT '
                  'stick is mounted.',
                  style: TextStyle(color: p.text, fontSize: 13),
                ),
              ],
            ),
          ),
        ],
        if (_showTargetSelector && selectedTarget != null) ...[
          const SizedBox(height: 16),
          InputDecorator(
            decoration: const InputDecoration(
              labelText: 'Recover onto',
              contentPadding: EdgeInsets.symmetric(horizontal: 12, vertical: 4),
            ),
            child: DropdownButtonHideUnderline(
              child: DropdownButton<String>(
                key: const Key('recover-target-dropdown'),
                focusNode: _targetFocus,
                value: selectedTarget.uuid,
                isExpanded: true,
                items: [
                  for (final target in _targets)
                    DropdownMenuItem<String>(
                      value: target.uuid,
                      child: Text(
                        _targetLabel(target),
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                ],
                onChanged: !editable || _targets.length < 2
                    ? null
                    : (uuid) {
                        if (uuid == null) return;
                        _selectTarget(uuid);
                      },
              ),
            ),
          ),
        ],
        const SizedBox(height: 16),
        TextField(
          enableIMEPersonalizedLearning: false,
          key: const Key('recover-folder-field'),
          controller: _nameCtrl,
          focusNode: _nameFocus,
          autofocus: hasTarget,
          enabled: editable,
          textInputAction: TextInputAction.next,
          decoration: InputDecoration(
            labelText: 'New folder name',
            hintText: '${widget.source.directory} recovered',
            errorText: _nameError,
          ),
          onChanged: (_) {
            _userEditedName = true;
            if (_nameError != null) {
              setState(() => _nameError = null);
            }
          },
          onSubmitted: (_) {
            if (_validateNameOnly()) {
              _passwordFocus.requestFocus();
            }
          },
        ),
        const SizedBox(height: 12),
        TextField(
          enableIMEPersonalizedLearning: false,
          enableSuggestions: false,
          autocorrect: false,
          key: const Key('recover-password-field'),
          controller: _passwordCtrl,
          focusNode: _passwordFocus,
          obscureText: _obscure,
          enabled: editable,
          textInputAction: TextInputAction.done,
          decoration: InputDecoration(
            labelText: 'Password',
            helperText: 'The new vault keeps the same password.',
            suffixIcon: ExcludeFocus(
              child: IconButton(
                icon: PyxisIcon(_obscure ? 'eye' : 'eye-off', size: 18),
                tooltip: _obscure ? 'Show password' : 'Hide password',
                onPressed: editable
                    ? () => setState(() => _obscure = !_obscure)
                    : null,
              ),
            ),
          ),
          onChanged: (_) {
            if (_localError != null) {
              setState(() => _localError = null);
            }
          },
          onSubmitted: (_) => unawaited(_submit()),
        ),
        const SizedBox(height: 8),
        CheckboxListTile(
          key: const Key('recover-include-partial'),
          contentPadding: EdgeInsets.zero,
          controlAffinity: ListTileControlAffinity.leading,
          value: _includePartial,
          onChanged: editable
              ? (v) => setState(() => _includePartial = v ?? false)
              : null,
          title: const Text(
            'Also keep files that were only partly saved',
            style: TextStyle(fontSize: 13.5),
          ),
        ),
        if (progress != null) ...[
          const SizedBox(height: 12),
          Container(
            key: const Key('recover-progress-panel'),
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: p.panel,
              border: Border.all(color: p.line),
              borderRadius: BorderRadius.circular(8),
            ),
            child: Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        progress.label,
                        style: TextStyle(color: p.text, fontSize: 13),
                      ),
                      const SizedBox(height: 6),
                      LinearProgressIndicator(value: progress.fraction),
                    ],
                  ),
                ),
                if (progress.cancellable) ...[
                  const SizedBox(width: 12),
                  OutlinedButton(
                    key: const Key('recover-cancel-op-button'),
                    onPressed: c.cancelOperation,
                    child: const Text('Cancel'),
                  ),
                ],
              ],
            ),
          ),
        ] else if (busy) ...[
          const SizedBox(height: 12),
          const LinearProgressIndicator(),
          const SizedBox(height: 6),
          Text(
            'Preparing recovery…',
            textAlign: TextAlign.center,
            style: TextStyle(color: p.muted, fontSize: 12.5),
          ),
        ],
        if (_localError != null) ...[
          const SizedBox(height: 12),
          Text(
            _localError!,
            style: TextStyle(color: p.danger, fontSize: 13),
          ),
        ],
        if (c.error != null) ...[
          const SizedBox(height: 12),
          PyxisErrorBanner(
            error: c.error!,
            onDismiss: c.clearError,
          ),
        ],
        const SizedBox(height: 16),
        FilledButton(
          key: const Key('recover-submit-button'),
          onPressed: editable ? () => unawaited(_submit()) : null,
          child: busy
              ? SizedBox(
                  height: 18,
                  width: 18,
                  child: CircularProgressIndicator(
                    strokeWidth: 2,
                    color: p.onAccent,
                  ),
                )
              : const Text('Recover vault'),
        ),
        if (!busy) ...[
          const SizedBox(height: 8),
          TextButton(
            key: const Key('recover-cancel-button'),
            autofocus: !hasTarget,
            onPressed: _cancel,
            child: const Text('Cancel'),
          ),
        ],
      ],
    );
  }

  Widget _buildSummary(PyxisPalette p, FfiSalvageView summary) {
    final recovered = summary.recovered.length;
    final partial = summary.partialRecovered.length;
    final lost = summary.lost.length;
    final folderName = _recoveredFolderName ?? '';

    return Column(
      key: const Key('recover-summary-view'),
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: p.success.withValues(alpha: 0.12),
            border: Border.all(color: p.success.withValues(alpha: 0.45)),
            borderRadius: BorderRadius.circular(8),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'Recovery finished',
                style: TextStyle(
                  color: p.success,
                  fontWeight: FontWeight.w700,
                  fontSize: 14,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                _recoveredSameVolume
                    ? 'Saved to "$folderName" on this stick. '
                          'The damaged folder "${widget.source.directory}" was left as it is.'
                    : 'Saved to "$folderName" on ${_recoveredTargetLabel ?? 'the chosen USB stick'}. '
                          'The damaged folder "${widget.source.directory}" on the original stick was left as it is.',
                style: TextStyle(color: p.text, fontSize: 13),
              ),
            ],
          ),
        ),
        const SizedBox(height: 14),
        Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: p.panel,
            border: Border.all(color: p.line),
            borderRadius: BorderRadius.circular(8),
          ),
          child: Column(
            children: [
              _SummaryRow(
                label: 'Recovered',
                value: plural(recovered, 'file'),
                valueColor: p.text,
              ),
              const SizedBox(height: 8),
              _SummaryRow(
                label: 'Partly recovered',
                value: plural(partial, 'file'),
                valueColor: partial > 0 ? p.warning : p.muted,
              ),
              const SizedBox(height: 8),
              _SummaryRow(
                label: 'Lost',
                value: plural(lost, 'file'),
                valueColor: lost > 0 ? p.danger : p.muted,
              ),
            ],
          ),
        ),
        const SizedBox(height: 14),
        Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: p.warning.withValues(alpha: 0.12),
            border: Border.all(color: p.warning.withValues(alpha: 0.45)),
            borderRadius: BorderRadius.circular(8),
          ),
          child: Text(
            kRecoverNotCopiedNotice,
            style: TextStyle(color: p.text, fontSize: 13),
          ),
        ),
        const SizedBox(height: 18),
        FilledButton(
          key: const Key('recover-done-button'),
          focusNode: _doneFocus,
          autofocus: true,
          onPressed: _closeSummary,
          child: const Text('Open recovered vault'),
        ),
      ],
    );
  }
}

class _SummaryRow extends StatelessWidget {
  const _SummaryRow({
    required this.label,
    required this.value,
    required this.valueColor,
  });

  final String label;
  final String value;
  final Color valueColor;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Row(
      children: [
        Expanded(
          child: Text(
            label,
            style: TextStyle(color: p.muted, fontSize: 13.5),
          ),
        ),
        Text(
          value,
          style: TextStyle(
            color: valueColor,
            fontWeight: FontWeight.w600,
            fontSize: 13.5,
          ),
        ),
      ],
    );
  }
}
