import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/pyxis_os_screens.dart';
import 'package:pyxis/platform/pyxis_os.dart';
import 'package:pyxis/platform/pyxis_os_import.dart';
import 'package:pyxis/platform/pyxis_os_sticks.dart';

/// Opens [PyxisOsImportScreen] to copy ciphertext of [source] onto one of the
/// other writable removable [targets].
Future<void> openPyxisOsImportScreen(
  BuildContext context, {
  required PyxisAppController controller,
  required PyxisOsVault source,
  required List<PyxisOsVolume> targets,
}) {
  return Navigator.of(context).push<void>(
    MaterialPageRoute<void>(
      builder: (_) => PyxisOsImportScreen(
        controller: controller,
        source: source,
        targets: targets,
      ),
    ),
  );
}

/// Start-screen action (F7) rendered under a vault on stick A only when at
/// least one other writable (FAT32/exFAT) removable volume B is mounted.
class PyxisOsImportButton extends StatelessWidget {
  const PyxisOsImportButton({
    super.key,
    required this.controller,
    required this.source,
    required this.volumes,
    required this.busy,
  });

  final PyxisAppController controller;
  final PyxisOsVault source;
  final List<PyxisOsVolume> volumes;
  final bool busy;

  @override
  Widget build(BuildContext context) {
    final targets = writableImportTargets(source, volumes);
    if (targets.isEmpty) return const SizedBox.shrink();
    return Padding(
      padding: const EdgeInsets.fromLTRB(12, 0, 12, 8),
      child: Align(
        alignment: Alignment.centerLeft,
        child: OutlinedButton.icon(
          onPressed: busy
              ? null
              : () => unawaited(
                  openPyxisOsImportScreen(
                    context,
                    controller: controller,
                    source: source,
                    targets: targets,
                  ),
                ),
          icon: const PyxisIcon('folder-input', size: 16),
          label: const Text('Import to another stick'),
        ),
      ),
    );
  }
}

/// F7 screen: pick target writable USB volume B, choose a new folder name,
/// verify the SOURCE vault password on A's read-only mount, then copy only
/// ciphertext (`vault.pxh`, `vault.pxc`) into B and open the imported vault.
class PyxisOsImportScreen extends StatefulWidget {
  const PyxisOsImportScreen({
    super.key,
    required this.controller,
    required this.source,
    required this.targets,
    @visibleForTesting this.loadPhrase,
    @visibleForTesting this.sourcePathOverride,
    @visibleForTesting this.vaultRootOverride,
    @visibleForTesting this.sysd,
    @visibleForTesting this.copyCiphertext,
  });

  final PyxisAppController controller;
  final PyxisOsVault source;
  final List<PyxisOsVolume> targets;

  @visibleForTesting
  final Future<PhraseResult> Function(PyxisOsVault vault)? loadPhrase;

  @visibleForTesting
  final String? sourcePathOverride;

  @visibleForTesting
  final String? vaultRootOverride;

  @visibleForTesting
  final SysdCaller? sysd;

  @visibleForTesting
  final VaultCiphertextCopier? copyCiphertext;

  @override
  State<PyxisOsImportScreen> createState() => _PyxisOsImportScreenState();
}

class _PyxisOsImportScreenState extends State<PyxisOsImportScreen> {
  late String _selectedTargetUuid;
  late final TextEditingController _nameCtrl;
  final TextEditingController _passwordCtrl = TextEditingController();
  final FocusNode _nameFocus = FocusNode();
  final FocusNode _passwordFocus = FocusNode();

  bool _obscure = true;
  String? _nameError;
  String? _localError;
  PhraseResult? _phrase;
  bool _phraseRequested = false;

  @override
  void initState() {
    super.initState();
    assert(widget.targets.isNotEmpty);
    final initialTarget = widget.targets.first;
    _selectedTargetUuid = initialTarget.uuid;
    final defaultName = _targetHasFolder(initialTarget, widget.source.directory)
        ? ''
        : widget.source.directory;
    _nameCtrl = TextEditingController(text: defaultName);

    final phraseLoader = widget.loadPhrase ?? (isPyxisOs ? showPhrase : null);
    if (phraseLoader != null) {
      _phraseRequested = true;
      unawaited(
        phraseLoader(widget.source).then((result) {
          if (mounted) setState(() => _phrase = result);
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
    super.dispose();
  }

  bool _targetHasFolder(PyxisOsVolume volume, String name) {
    final lower = name.toLowerCase();
    return volume.vaults.any((v) => v.directory.toLowerCase() == lower);
  }

  PyxisOsVolume get _selectedTarget => widget.targets.firstWhere(
    (v) => v.uuid == _selectedTargetUuid,
    orElse: () => widget.targets.first,
  );

  String _targetLabel(PyxisOsVolume volume) {
    final fs = volume.filesystem.isEmpty
        ? 'USB'
        : volume.filesystem.toUpperCase();
    return 'USB stick ($fs · ${volume.uuid})';
  }

  bool _validateNameOnly() {
    final name = _nameCtrl.text.trim();
    if (name.isEmpty) {
      setState(() => _nameError = 'Type a new folder name for the target stick.');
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
    if (_targetHasFolder(_selectedTarget, name)) {
      setState(
        () => _nameError = 'That folder name already exists on the target stick.',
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
    if (widget.controller.busy) return;
    if (!_validateNameOnly()) return;
    final password = _passwordCtrl.text;
    if (password.isEmpty) {
      setState(() => _localError = 'Type the source vault password.');
      _passwordFocus.requestFocus();
      return;
    }
    setState(() => _localError = null);

    final ok = await widget.controller.importOsVault(
      source: widget.source,
      targetVolume: _selectedTarget,
      targetName: _nameCtrl.text.trim(),
      password: password,
      sourcePathOverride: widget.sourcePathOverride,
      vaultRootOverride: widget.vaultRootOverride,
      sysd: widget.sysd,
      copyCiphertext: widget.copyCiphertext,
    );
    if (!mounted) return;
    if (ok) {
      _passwordCtrl.clear();
      Navigator.of(context).pop();
    } else if (widget.controller.error?.code == 'wrong-password') {
      _passwordCtrl.clear();
      _passwordFocus.requestFocus();
    }
  }

  void _cancel() {
    if (widget.controller.busy) return;
    widget.controller.clearError();
    widget.controller.backend.forgetVerified();
    Navigator.of(context).pop();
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
        return PopScope(
          canPop: !busy,
          child: Scaffold(
            appBar: AppBar(
              leading: IconButton(
                icon: const PyxisIcon('arrow-left', size: 20),
                tooltip: 'Back',
                onPressed: busy ? null : _cancel,
              ),
              title: const Text('Import vault to another stick'),
            ),
            body: Center(
              child: SingleChildScrollView(
                padding: const EdgeInsets.all(24),
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 440),
                  child: Column(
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
                              'Source vault: ${widget.source.directory}',
                              style: TextStyle(
                                color: p.text,
                                fontWeight: FontWeight.w600,
                                fontSize: 14,
                              ),
                            ),
                            const SizedBox(height: 4),
                            Text(
                              'Read-only copy on a USB stick '
                              '(${widget.source.filesystem.toUpperCase()}). '
                              'Only encrypted vault files (vault.pxh and '
                              'vault.pxc) are copied; your phrase is not copied.',
                              style: TextStyle(color: p.muted, fontSize: 12.5),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(height: 16),
                      DropdownButtonFormField<String>(
                        initialValue: _selectedTarget.uuid,
                        isExpanded: true,
                        decoration: const InputDecoration(
                          labelText: 'Target USB stick',
                        ),
                        items: [
                          for (final target in widget.targets)
                            DropdownMenuItem<String>(
                              value: target.uuid,
                              child: Text(
                                _targetLabel(target),
                                overflow: TextOverflow.ellipsis,
                              ),
                            ),
                        ],
                        onChanged: busy
                            ? null
                            : (uuid) {
                                if (uuid == null) return;
                                setState(() {
                                  _selectedTargetUuid = uuid;
                                  _nameError = null;
                                  _localError = null;
                                });
                                _nameFocus.requestFocus();
                              },
                      ),
                      const SizedBox(height: 12),
                      TextField(
                        controller: _nameCtrl,
                        focusNode: _nameFocus,
                        autofocus: true,
                        enabled: !busy,
                        textInputAction: TextInputAction.next,
                        decoration: InputDecoration(
                          labelText: 'New vault folder name',
                          hintText: 'Photos',
                          errorText: _nameError,
                        ),
                        onChanged: (_) {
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
                        controller: _passwordCtrl,
                        focusNode: _passwordFocus,
                        obscureText: _obscure,
                        enabled: !busy,
                        textInputAction: TextInputAction.done,
                        decoration: InputDecoration(
                          labelText: 'Source vault password',
                          suffixIcon: IconButton(
                            icon: PyxisIcon(
                              _obscure ? 'eye' : 'eye-off',
                              size: 18,
                            ),
                            tooltip: _obscure
                                ? 'Show password'
                                : 'Hide password',
                            onPressed: () =>
                                setState(() => _obscure = !_obscure),
                          ),
                        ),
                        onChanged: (_) {
                          if (_localError != null) {
                            setState(() => _localError = null);
                          }
                        },
                        onSubmitted: (_) => unawaited(_submit()),
                      ),
                      if (progress != null) ...[
                        const SizedBox(height: 14),
                        LinearProgressIndicator(value: progress.fraction),
                        const SizedBox(height: 6),
                        Text(
                          progress.label,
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
                        onPressed: busy ? null : () => unawaited(_submit()),
                        child: busy
                            ? SizedBox(
                                height: 18,
                                width: 18,
                                child: CircularProgressIndicator(
                                  strokeWidth: 2,
                                  color: p.onAccent,
                                ),
                              )
                            : const Text('Import and open vault'),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        );
      },
    );
  }
}
