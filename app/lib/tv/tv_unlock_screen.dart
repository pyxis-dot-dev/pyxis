import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/tv/tv_models.dart';
import 'package:pyxis/tv/tv_theme.dart';

/// Callback invoked when the user submits unlock credentials on Android TV.
///
/// [serverSecret] is non-null only for `TvCredentialMode.askEveryTime` remote
/// profiles and is cleared from the UI controller immediately before this runs.
typedef TvUnlockSubmit = Future<bool> Function({
  required String passphrase,
  String? serverSecret,
});

/// 10-foot TV unlock screen for both Remote Vaults and Read-Only USB Vaults.
///
/// Prompts for a server credential when opening an `askEveryTime` remote
/// profile, supports Android TV Remote app / keyboard passphrase entry, shows
/// optional USB keyfile selection, displays Argon2 progress with Cancel, and
/// clears every secret [TextEditingController] immediately on submit, cancel,
/// and dispose.
class TvUnlockScreen extends StatefulWidget {
  const TvUnlockScreen({
    super.key,
    required this.app,
    required this.source,
    required this.onBack,
    this.onUnlock,
    this.onPickKeyfile,
    this.requiresKeyfileOverride,
  });

  final PyxisAppController app;
  final TvVaultSource source;
  final VoidCallback onBack;
  final TvUnlockSubmit? onUnlock;
  final Future<String?> Function()? onPickKeyfile;
  final bool? requiresKeyfileOverride;

  @override
  State<TvUnlockScreen> createState() => _TvUnlockScreenState();
}

class _TvUnlockScreenState extends State<TvUnlockScreen> {
  final TextEditingController _serverSecretCtrl = TextEditingController();
  final TextEditingController _passphraseCtrl = TextEditingController();
  final FocusNode _passphraseFocus = FocusNode();
  PyxisUiError? _localError;

  bool get _requiresKeyfile =>
      widget.requiresKeyfileOverride ??
      (widget.app.pendingFolder?.requiresKeyfile ?? false);

  void _clearSecretControllers() {
    _serverSecretCtrl.clear();
    _passphraseCtrl.clear();
  }

  @override
  void dispose() {
    _clearSecretControllers();
    _serverSecretCtrl.dispose();
    _passphraseCtrl.dispose();
    _passphraseFocus.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (widget.app.busy) return;
    final needsServer = widget.source.requiresServerCredential;
    final serverSecret = needsServer ? _serverSecretCtrl.text : null;
    final passphrase = _passphraseCtrl.text;

    if (needsServer && (serverSecret == null || serverSecret.isEmpty)) {
      setState(() {
        _localError = PyxisUiError(
          code: 'invalid-input',
          message: 'Enter the server credential for this remote vault.',
        );
      });
      return;
    }
    if (passphrase.isEmpty) {
      setState(() {
        _localError = PyxisUiError(
          code: 'invalid-input',
          message: 'Enter the vault passphrase.',
        );
      });
      return;
    }

    // Wipe both secret controllers before invoking Argon2 / network unlock.
    _clearSecretControllers();
    setState(() => _localError = null);

    if (widget.onUnlock != null) {
      await widget.onUnlock!(
        passphrase: passphrase,
        serverSecret: serverSecret,
      );
    } else {
      await widget.app.unlockWithPassword(passphrase);
    }
  }

  void _handleCancelOrBack() {
    _clearSecretControllers();
    if (widget.app.busy) {
      widget.app.cancelOperation();
      return;
    }
    widget.onBack();
  }

  Future<void> _pickKeyfile() async {
    if (widget.onPickKeyfile != null) {
      await widget.onPickKeyfile!();
    } else {
      await widget.app.pickKeyfile();
    }
  }

  PyxisUiError? _enrichError(PyxisUiError? raw) {
    if (raw == null) return null;
    if (raw.code == 'not-enough-memory') {
      return PyxisUiError(
        code: raw.code,
        message: raw.message,
        hint:
            'This Android TV device does not have enough free memory for this '
            'vault\'s Argon2 memory setting. Close other TV apps or change the '
            'vault password on a desktop using the Balanced (64 MiB) preset.',
        detail: raw.detail,
      );
    }
    final lowerMsg = '${raw.message} ${raw.detail}'.toLowerCase();
    if (lowerMsg.contains('unreachable')) {
      return PyxisUiError(
        code: raw.code,
        message: raw.message,
        hint:
            'Could not reach the remote server. Check your TV\'s network '
            'connection and confirm the server is online, then try again.',
        detail: raw.detail,
      );
    }
    return raw;
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return ListenableBuilder(
      listenable: widget.app,
      builder: (context, _) {
        final app = widget.app;
        final activeError = _enrichError(_localError ?? app.error);
        final progress = app.progress;

        return Focus(
          canRequestFocus: false,
          skipTraversal: true,
          onKeyEvent: (_, event) {
            if (event is KeyDownEvent && isTvBackKey(event.logicalKey)) {
              _handleCancelOrBack();
              return KeyEventResult.handled;
            }
            return KeyEventResult.ignored;
          },
          child: TvOverscanScaffold(
            body: Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 680),
                child: SingleChildScrollView(
                  child: Container(
                    padding: const EdgeInsets.all(28),
                    decoration: BoxDecoration(
                      color: p.panel,
                      borderRadius: BorderRadius.circular(16),
                      border: Border.all(color: p.line, width: 1.5),
                    ),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            TvActionButton(
                              label: 'Back',
                              icon: 'arrow-left',
                              compact: true,
                              onPressed: _handleCancelOrBack,
                            ),
                            const SizedBox(width: 14),
                            TvBadge(
                              label: widget.source.badgeLabel,
                              color: p.accent.withValues(alpha: 0.16),
                              textColor: p.accent,
                            ),
                            const SizedBox(width: 8),
                            TvBadge(
                              label: 'Read-Only',
                              color: p.panel2,
                              textColor: p.muted,
                            ),
                          ],
                        ),
                        const SizedBox(height: 20),
                        Text(
                          widget.source.displayName,
                          style: TextStyle(
                            color: p.text,
                            fontSize: 28,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          widget.source.subtitle,
                          style: TextStyle(color: p.muted, fontSize: 14),
                        ),
                        const SizedBox(height: 22),
                        if (widget.source.requiresServerCredential) ...[
                          TvTextField(
                            fieldKey: const Key(
                              'tv_unlock_server_secret_field',
                            ),
                            controller: _serverSecretCtrl,
                            enabled: !app.busy,
                            obscureText: true,
                            enableSuggestions: false,
                            autocorrect: false,
                            textInputAction: TextInputAction.next,
                            onSubmitted: (_) => _passphraseFocus.requestFocus(),
                            labelText: 'Server Credential',
                            hintText:
                                'Password or PEM key — held in RAM only, wiped on Lock',
                          ),
                          const SizedBox(height: 14),
                        ],
                        TvTextField(
                          fieldKey: const Key('tv_unlock_passphrase_field'),
                          controller: _passphraseCtrl,
                          focusNode: _passphraseFocus,
                          enabled: !app.busy,
                          obscureText: true,
                          enableSuggestions: false,
                          autocorrect: false,
                          textInputAction: TextInputAction.done,
                          onSubmitted: (_) => unawaited(_submit()),
                          labelText: 'Vault Passphrase',
                          hintText:
                              'Press OK to type with Android TV Remote or keyboard',
                        ),
                        if (_requiresKeyfile) ...[
                          const SizedBox(height: 16),
                          Container(
                            width: double.infinity,
                            padding: const EdgeInsets.all(14),
                            decoration: BoxDecoration(
                              color: p.panel2,
                              borderRadius: BorderRadius.circular(10),
                              border: Border.all(color: p.line),
                            ),
                            child: Row(
                              children: [
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    children: [
                                      Text(
                                        'USB Keyfile Required',
                                        style: TextStyle(
                                          color: p.text,
                                          fontWeight: FontWeight.w600,
                                          fontSize: 15,
                                        ),
                                      ),
                                      const SizedBox(height: 4),
                                      Text(
                                        app.pendingKeyfileName ??
                                            'No USB keyfile selected yet',
                                        style: TextStyle(
                                          color: p.muted,
                                          fontSize: 13,
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                                const SizedBox(width: 12),
                                TvActionButton(
                                  label: 'Select USB Keyfile',
                                  compact: true,
                                  onPressed: app.busy
                                      ? null
                                      : () => unawaited(_pickKeyfile()),
                                ),
                              ],
                            ),
                          ),
                        ],
                        if (app.busy || progress != null) ...[
                          const SizedBox(height: 18),
                          Container(
                            width: double.infinity,
                            padding: const EdgeInsets.all(14),
                            decoration: BoxDecoration(
                              color: p.panel2,
                              borderRadius: BorderRadius.circular(10),
                              border: Border.all(color: p.line),
                            ),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  progress?.label.isNotEmpty == true
                                      ? progress!.label
                                      : 'Deriving key with Argon2id…',
                                  style: TextStyle(
                                    color: p.text,
                                    fontWeight: FontWeight.w600,
                                    fontSize: 14,
                                  ),
                                ),
                                const SizedBox(height: 10),
                                LinearProgressIndicator(
                                  value: progress?.fraction,
                                  color: p.accent,
                                  backgroundColor: p.bg,
                                ),
                                if (progress?.detail != null) ...[
                                  const SizedBox(height: 6),
                                  Text(
                                    progress!.detail!,
                                    style: TextStyle(
                                      color: p.muted,
                                      fontSize: 12,
                                    ),
                                  ),
                                ],
                              ],
                            ),
                          ),
                        ],
                        if (activeError != null) ...[
                          const SizedBox(height: 16),
                          PyxisErrorBanner(
                            error: activeError,
                            onDismiss: () {
                              setState(() => _localError = null);
                              app.clearError();
                            },
                          ),
                        ],
                        const SizedBox(height: 22),
                        Row(
                          mainAxisAlignment: MainAxisAlignment.end,
                          children: [
                            if (app.busy)
                              TvActionButton(
                                label: 'Cancel',
                                variant: TvActionVariant.danger,
                                onPressed: _handleCancelOrBack,
                              )
                            else ...[
                              TvActionButton(
                                label: 'Cancel',
                                onPressed: _handleCancelOrBack,
                              ),
                              const SizedBox(width: 12),
                              TvActionButton(
                                label: 'Unlock',
                                icon: 'lock',
                                variant: TvActionVariant.primary,
                                onPressed: () => unawaited(_submit()),
                              ),
                            ],
                          ],
                        ),
                      ],
                    ),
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
