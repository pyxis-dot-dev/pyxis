import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';

/// Formats a `PYXIS-XXXX-...` recovery key across two balanced lines (7 groups
/// per line) for easy visual verification and offline transcription.
List<String> formatRecoveryKeyRows(String key) {
  final clean = key.trim();
  final body = clean.toUpperCase().startsWith('PYXIS-')
      ? clean.substring(6)
      : clean;
  final groups = body.split('-').where((g) => g.isNotEmpty).toList();
  if (groups.length == 14) {
    return [
      'PYXIS-${groups.sublist(0, 7).join('-')}',
      groups.sublist(7, 14).join('-'),
    ];
  }
  return [clean];
}

/// One-time display of a newly generated 256-bit Printable Recovery Key.
///
/// Forces explicit acknowledgement before dismissal, holds auto-lock so the
/// key cannot vanish mid-transcription, and copies via `app.secureClipboard`
/// (30-second auto-clear + immediate wipe on Lock).
Future<void> showRecoveryKeyRevealDialog(
  BuildContext context, {
  required PyxisAppController app,
  required String recoveryKey,
}) async {
  final rows = formatRecoveryKeyRows(recoveryKey);
  final groups = recoveryKey
      .trim()
      .split('-')
      .where((g) => g.isNotEmpty)
      .toList();
  var confirmedSaved = false;
  final releaseHold = app.autoLock.beginHold();

  try {
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) {
        return StatefulBuilder(
          builder: (ctx, setState) {
            final p = PyxisPalette.of(ctx);
            final narrow = MediaQuery.sizeOf(ctx).width < 460;
            return PopScope(
              canPop: confirmedSaved,
              child: AlertDialog(
                title: const Text('Save your Recovery Key'),
                content: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 460),
                  child: SingleChildScrollView(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Container(
                          padding: const EdgeInsets.all(10),
                          decoration: BoxDecoration(
                            color: p.warning.withValues(alpha: 0.12),
                            border: Border.all(
                              color: p.warning.withValues(alpha: 0.45),
                            ),
                            borderRadius: BorderRadius.circular(8),
                          ),
                          child: Text(
                            'Shown ONCE only — Pyxis never stores this key in plaintext. '
                            'Write it down (or copy it to print offline) and keep it in a '
                            'secure physical place (fireproof safe or deposit box). Never '
                            'take a photo of it or store it next to your vault.',
                            style: TextStyle(color: p.warning, fontSize: 12.5),
                          ),
                        ),
                        const SizedBox(height: 14),
                        Container(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 14,
                            vertical: 14,
                          ),
                          decoration: BoxDecoration(
                            color: p.panel2,
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(
                              color: p.accent.withValues(alpha: 0.5),
                            ),
                          ),
                          child: narrow && groups.length > 2
                              ? Wrap(
                                  alignment: WrapAlignment.center,
                                  spacing: 6,
                                  runSpacing: 6,
                                  children: [
                                    for (var i = 0; i < groups.length; i++)
                                      Text(
                                        i == groups.length - 1
                                            ? groups[i]
                                            : '${groups[i]}-',
                                        style: TextStyle(
                                          fontFamily: 'monospace',
                                          fontSize: 13.5,
                                          fontWeight: FontWeight.w600,
                                          letterSpacing: 0.4,
                                          color: p.text,
                                        ),
                                      ),
                                  ],
                                )
                              : Text(
                                  rows.join('\n'),
                                  textAlign: TextAlign.center,
                                  style: TextStyle(
                                    fontFamily: 'monospace',
                                    fontSize: 13.5,
                                    fontWeight: FontWeight.w600,
                                    letterSpacing: 0.4,
                                    height: 1.55,
                                    color: p.text,
                                  ),
                                ),
                        ),
                        const SizedBox(height: 10),
                        ListenableBuilder(
                          listenable: app.secureClipboard,
                          builder: (_, _) {
                            final rem = app.secureClipboard.remainingSeconds;
                            return Wrap(
                              spacing: 8,
                              runSpacing: 8,
                              crossAxisAlignment: WrapCrossAlignment.center,
                              children: [
                                OutlinedButton.icon(
                                  onPressed: () => unawaited(
                                    app.secureClipboard.copySensitive(
                                      recoveryKey,
                                    ),
                                  ),
                                  icon: const PyxisIcon('copy', size: 16),
                                  label: Text(
                                    rem != null
                                        ? 'Copied — clears in ${rem}s'
                                        : 'Copy (auto-clears in 30s)',
                                  ),
                                ),
                                if (rem != null)
                                  TextButton(
                                    onPressed: () => unawaited(
                                      app.secureClipboard.clearNow(),
                                    ),
                                    child: const Text('Clear now'),
                                  ),
                              ],
                            );
                          },
                        ),
                        const SizedBox(height: 12),
                        CheckboxListTile(
                          contentPadding: EdgeInsets.zero,
                          controlAffinity: ListTileControlAffinity.leading,
                          value: confirmedSaved,
                          onChanged: (v) =>
                              setState(() => confirmedSaved = v ?? false),
                          title: const Text(
                            'I have saved this recovery key somewhere safe',
                            style: TextStyle(fontSize: 13.5),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
                actions: [
                  FilledButton(
                    onPressed: confirmedSaved
                        ? () => Navigator.of(ctx).pop()
                        : null,
                    child: const Text('Done'),
                  ),
                ],
              ),
            );
          },
        );
      },
    );
  } finally {
    releaseHold();
  }
}

/// Emergency unlock & password reset dialog using a 256-bit Recovery Key
/// (Header v3 Key Slot Type 2).
///
/// Bypasses both a forgotten password and a lost keyfile, atomically sets a
/// new password (and optional new keyfile), and unlocks the vault.
Future<bool> showRecoveryKeyUnlockDialog(
  BuildContext context, {
  required PyxisAppController app,
}) async {
  final ok = await showDialog<bool>(
    context: context,
    builder: (_) => _RecoveryKeyUnlockDialog(app: app),
  );
  if (ok != true) {
    // Do not leave a failed recovery-key error lingering on UnlockScreen
    // after the user cancels or dismisses the dialog.
    app.clearError();
  }
  return ok == true;
}

class _RecoveryKeyUnlockDialog extends StatefulWidget {
  const _RecoveryKeyUnlockDialog({required this.app});

  final PyxisAppController app;

  @override
  State<_RecoveryKeyUnlockDialog> createState() =>
      _RecoveryKeyUnlockDialogState();
}

class _RecoveryKeyUnlockDialogState extends State<_RecoveryKeyUnlockDialog> {
  final TextEditingController _recCtrl = TextEditingController();
  final TextEditingController _passCtrl = TextEditingController();
  final TextEditingController _confirmCtrl = TextEditingController();
  bool _keepRecovery = false;
  bool _attachKeyfile = false;
  bool _obscure = true;
  bool _busy = false;
  String? _localError;
  PyxisUiError? _backendError;

  @override
  void dispose() {
    _recCtrl.clear();
    _passCtrl.clear();
    _confirmCtrl.clear();
    _recCtrl.dispose();
    _passCtrl.dispose();
    _confirmCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final app = widget.app;
    final minChars = app.appInfo.minPasswordChars.toInt();
    final rec = _recCtrl.text.trim();
    final newPass = _passCtrl.text;
    if (rec.isEmpty) {
      setState(() => _localError = 'Enter your recovery key.');
      return;
    }
    if (newPass.runes.length < minChars) {
      setState(
        () => _localError =
            'Use at least $minChars characters for the new password.',
      );
      return;
    }
    if (newPass != _confirmCtrl.text) {
      setState(() => _localError = 'The two passwords do not match.');
      return;
    }
    if (_attachKeyfile && app.pendingKeyfileName == null) {
      setState(
        () => _localError =
            'Choose or generate a keyfile first, or turn off keyfile 2FA.',
      );
      return;
    }
    setState(() {
      _busy = true;
      _localError = null;
      _backendError = null;
    });
    try {
      final unlocked = await app.unlockWithRecoveryKey(
        recoveryKey: rec,
        newPassword: newPass,
        keepRecovery: _keepRecovery,
        usePendingKeyfile: _attachKeyfile,
      );
      if (unlocked && mounted) {
        Navigator.of(context).pop(true);
      } else if (mounted) {
        setState(() {
          _busy = false;
          _backendError = app.error;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _backendError = PyxisUiError.from(e);
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final app = widget.app;
    final minChars = app.appInfo.minPasswordChars.toInt();

    return AlertDialog(
      title: const Text('Unlock with Recovery Key'),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 460),
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                'Enter your 256-bit recovery key to unlock this vault and '
                'set a new password (this also clears any lost keyfile 2FA '
                'unless you attach a new keyfile below).',
                style: TextStyle(color: p.muted, fontSize: 13),
              ),
              const SizedBox(height: 12),
              TextField(
                enableIMEPersonalizedLearning: false,
                enableSuggestions: false,
                autocorrect: false,
                controller: _recCtrl,
                autofocus: true,
                enabled: !_busy,
                maxLines: 2,
                style: const TextStyle(
                  fontFamily: 'monospace',
                  fontSize: 13,
                ),
                decoration: const InputDecoration(
                  labelText: 'Recovery key',
                  hintText: 'PYXIS-XXXX-XXXX-…',
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                enableIMEPersonalizedLearning: false,
                enableSuggestions: false,
                autocorrect: false,
                controller: _passCtrl,
                obscureText: _obscure,
                enabled: !_busy,
                decoration: InputDecoration(
                  labelText: 'New password (min $minChars characters)',
                  suffixIcon: IconButton(
                    icon: PyxisIcon(_obscure ? 'eye' : 'eye-off', size: 18),
                    onPressed: () => setState(() => _obscure = !_obscure),
                  ),
                ),
              ),
              const SizedBox(height: 10),
              TextField(
                enableIMEPersonalizedLearning: false,
                enableSuggestions: false,
                autocorrect: false,
                controller: _confirmCtrl,
                obscureText: _obscure,
                enabled: !_busy,
                decoration: const InputDecoration(
                  labelText: 'Confirm new password',
                ),
                onSubmitted: (_) => unawaited(_submit()),
              ),
              const SizedBox(height: 8),
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                controlAffinity: ListTileControlAffinity.leading,
                value: _keepRecovery,
                onChanged: _busy
                    ? null
                    : (v) => setState(() => _keepRecovery = v ?? false),
                title: const Text(
                  'Keep this recovery key active',
                  style: TextStyle(fontSize: 13),
                ),
                subtitle: Text(
                  'Unchecked (recommended): revokes this key after reset so you can generate a fresh one.',
                  style: TextStyle(color: p.muted, fontSize: 11.5),
                ),
              ),
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                controlAffinity: ListTileControlAffinity.leading,
                value: _attachKeyfile,
                onChanged: _busy
                    ? null
                    : (v) => setState(() => _attachKeyfile = v ?? false),
                title: const Text(
                  'Attach a new keyfile (2FA)',
                  style: TextStyle(fontSize: 13),
                ),
              ),
              if (_attachKeyfile)
                ListenableBuilder(
                  listenable: app,
                  builder: (_, _) => Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      OutlinedButton(
                        onPressed: _busy
                            ? null
                            : () => unawaited(app.pickKeyfile()),
                        child: const Text('Pick keyfile…'),
                      ),
                      OutlinedButton(
                        onPressed: _busy
                            ? null
                            : () => unawaited(app.generateKeyfile()),
                        child: const Text('Generate keyfile…'),
                      ),
                      if (app.pendingKeyfileName != null)
                        InputChip(
                          label: Text(app.pendingKeyfileName!),
                          onDeleted: _busy
                              ? null
                              : () => unawaited(app.clearPendingKeyfile()),
                        ),
                    ],
                  ),
                ),
              if (_localError != null) ...[
                const SizedBox(height: 10),
                Text(_localError!, style: TextStyle(color: p.danger)),
              ],
              if (_backendError != null) ...[
                const SizedBox(height: 10),
                PyxisErrorBanner(
                  error: _backendError!,
                  onDismiss: () => setState(() => _backendError = null),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _busy ? null : () => Navigator.of(context).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: _busy ? null : () => unawaited(_submit()),
          child: _busy
              ? SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(
                    strokeWidth: 2,
                    color: p.onAccent,
                  ),
                )
              : const Text('Reset password & unlock'),
        ),
      ],
    );
  }
}
