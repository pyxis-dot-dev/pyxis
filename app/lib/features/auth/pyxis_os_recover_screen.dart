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

/// Opens [PyxisOsRecoverScreen] to recover a degraded vault [source] into a
/// new folder on the same stick (F8 Option A).
Future<void> openPyxisOsRecoverScreen(
  BuildContext context, {
  required PyxisAppController controller,
  required PyxisOsVault source,
  @visibleForTesting Iterable<String>? existingFolders,
  @visibleForTesting VolumeFolderLister? listVolumeFolders,
  @visibleForTesting String? sourcePathOverride,
  @visibleForTesting SysdCaller? sysd,
}) {
  return Navigator.of(context).push<void>(
    MaterialPageRoute<void>(
      builder: (_) => PyxisOsRecoverScreen(
        controller: controller,
        source: source,
        existingFolders: existingFolders,
        listVolumeFolders: listVolumeFolders,
        sourcePathOverride: sourcePathOverride,
        sysd: sysd,
      ),
    ),
  );
}

/// F8 Option A screen: recover a degraded vault on a USB stick into a new
/// folder on the same stick, leaving the damaged original untouched.
class PyxisOsRecoverScreen extends StatefulWidget {
  const PyxisOsRecoverScreen({
    super.key,
    required this.controller,
    required this.source,
    @visibleForTesting this.existingFolders,
    @visibleForTesting this.listVolumeFolders,
    @visibleForTesting this.sourcePathOverride,
    @visibleForTesting this.sysd,
  });

  final PyxisAppController controller;
  final PyxisOsVault source;

  /// Optional pre-populated existing folder names on the volume (for tests).
  @visibleForTesting
  final Iterable<String>? existingFolders;

  /// Optional async lister for existing names on the volume (for tests).
  @visibleForTesting
  final VolumeFolderLister? listVolumeFolders;

  @visibleForTesting
  final String? sourcePathOverride;

  @visibleForTesting
  final SysdCaller? sysd;

  @override
  State<PyxisOsRecoverScreen> createState() => _PyxisOsRecoverScreenState();
}

class _PyxisOsRecoverScreenState extends State<PyxisOsRecoverScreen> {
  late final TextEditingController _nameCtrl;
  final TextEditingController _passwordCtrl = TextEditingController();
  final FocusNode _nameFocus = FocusNode(debugLabel: 'recover folder name');
  final FocusNode _passwordFocus = FocusNode(debugLabel: 'recover password');
  final FocusNode _doneFocus = FocusNode(debugLabel: 'recover done');

  late Set<String> _existingLower;
  bool _userEditedName = false;
  bool _obscure = true;
  bool _includePartial = false;
  String? _nameError;
  String? _localError;
  FfiSalvageView? _summary;
  String? _recoveredFolderName;

  bool get _writable => widget.source.writable;

  @override
  void initState() {
    super.initState();
    final initialExisting = <String>[
      widget.source.directory,
      ...?widget.existingFolders,
    ];
    _existingLower = {
      for (final name in initialExisting) name.trim().toLowerCase(),
    };
    _nameCtrl = TextEditingController(
      text: suggestRecoveredVaultName(widget.source.directory, initialExisting),
    );

    final lister =
        widget.listVolumeFolders ??
        (widget.existingFolders == null ? listVolumeFolderNames : null);
    if (lister != null) {
      unawaited(
        lister(widget.source.uuid).then((names) {
          if (!mounted) return;
          final merged = <String>[widget.source.directory, ...names];
          final lower = {
            for (final name in merged) name.trim().toLowerCase(),
          };
          setState(() {
            _existingLower = lower;
            if (!_userEditedName) {
              final current = _nameCtrl.text.trim();
              if (current.isEmpty ||
                  !isValidVaultDirectoryName(current) ||
                  lower.contains(current.toLowerCase())) {
                final next = suggestRecoveredVaultName(
                  widget.source.directory,
                  merged,
                );
                _nameCtrl.value = TextEditingValue(
                  text: next,
                  selection: TextSelection.collapsed(offset: next.length),
                );
              }
            }
          });
        }).catchError((Object _) {
          // Best-effort listing; sysd enforces uniqueness on vault_expose.
        }),
      );
    }
  }

  @override
  void dispose() {
    _passwordCtrl.clear();
    _passwordCtrl.dispose();
    _nameCtrl.dispose();
    _nameFocus.dispose();
    _passwordFocus.dispose();
    _doneFocus.dispose();
    super.dispose();
  }

  bool _validateNameOnly() {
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
    if (name.toLowerCase() == widget.source.directory.toLowerCase()) {
      setState(
        () => _nameError =
            'Choose a new folder name different from the damaged vault.',
      );
      _nameFocus.requestFocus();
      return false;
    }
    if (_existingLower.contains(name.toLowerCase())) {
      setState(
        () => _nameError = 'That folder name already exists on this stick.',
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
    if (widget.controller.busy || !_writable || _summary != null) return;
    if (!_validateNameOnly()) return;
    final password = _passwordCtrl.text;
    if (password.isEmpty) {
      setState(() => _localError = 'Type the vault password.');
      _passwordFocus.requestFocus();
      return;
    }
    setState(() => _localError = null);

    final targetName = _nameCtrl.text.trim();
    final targetVolume = PyxisOsVolume(
      device: widget.source.device,
      uuid: widget.source.uuid,
      filesystem: widget.source.filesystem,
      vaults: [widget.source],
    );

    final report = await widget.controller.recoverOsVault(
      source: widget.source,
      targetVolume: targetVolume,
      targetName: targetName,
      sourcePassword: password,
      destPassword: password,
      includePartial: _includePartial,
      sourcePathOverride: widget.sourcePathOverride,
      sysd: widget.sysd,
    );
    if (!mounted) return;

    if (report != null) {
      _passwordCtrl.clear();
      setState(() {
        _summary = report;
        _recoveredFolderName = targetName;
      });
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted && _doneFocus.canRequestFocus) {
          _doneFocus.requestFocus();
        }
      });
      return;
    }

    if (widget.controller.screen == AppScreen.start) {
      _passwordCtrl.clear();
      if (Navigator.of(context).canPop()) {
        Navigator.of(context).pop();
      }
      return;
    }

    if (widget.controller.error?.code == 'invalid-input') {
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
    final editable = !busy && _writable;
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const BootTrustNotice(),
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
                'Your files are copied into a new folder on this stick. '
                'The damaged folder is left as it is. '
                'You need free space for a second copy.',
                style: TextStyle(color: p.muted, fontSize: 12.5),
              ),
            ],
          ),
        ),
        if (!_writable) ...[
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
                  'This stick cannot be written to.',
                  style: TextStyle(color: p.text, fontSize: 13),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 16),
        TextField(
          key: const Key('recover-folder-field'),
          controller: _nameCtrl,
          focusNode: _nameFocus,
          autofocus: _writable,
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
            autofocus: !_writable,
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
                'Saved to "$folderName" on this stick. '
                'The damaged folder "${widget.source.directory}" was left as it is.',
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
