import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/tv/tv_models.dart';
import 'package:pyxis/tv/tv_theme.dart';

/// What to tell the user about a failed call.
String tvErrorText(Object error) {
  if (error is FfiError) {
    final hint = error.code == 'not-on-this-device'
        // This TV has no hardware that keeps the key for the login.
        ? 'Choose "Ask every time" instead, with a password or a key file.'
        : error.hint.trim();
    return hint.isNotEmpty ? '${error.message} $hint' : error.message;
  }
  return '$error';
}

/// Frame of a 10-foot dialog. The Back key of the remote runs [onBack].
class TvDialogFrame extends StatelessWidget {
  const TvDialogFrame({
    super.key,
    required this.title,
    required this.child,
    this.subtitle,
    this.message,
    this.onBack,
  });

  final String title;
  final String? subtitle;

  /// Above [child], where it is seen without scrolling.
  final Widget? message;
  final Widget child;
  final VoidCallback? onBack;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Dialog(
      backgroundColor: p.panel,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: p.line, width: 1.5),
      ),
      child: Focus(
        canRequestFocus: false,
        skipTraversal: true,
        onKeyEvent: (_, event) {
          if (event is KeyDownEvent && isTvBackKey(event.logicalKey)) {
            onBack != null ? onBack!() : Navigator.of(context).pop();
            return KeyEventResult.handled;
          }
          return KeyEventResult.ignored;
        },
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 560),
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    color: p.text,
                    fontSize: 22,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                if (subtitle != null) ...[
                  const SizedBox(height: 6),
                  Text(
                    subtitle!,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(color: p.muted, fontSize: 14),
                  ),
                ],
                if (message != null) ...[const SizedBox(height: 14), message!],
                const SizedBox(height: 18),
                Flexible(child: SingleChildScrollView(child: child)),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// How something ended, in the color for that.
class TvMessageBox extends StatelessWidget {
  const TvMessageBox({super.key, required this.text, this.isError = false});

  final String text;
  final bool isError;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final color = isError ? p.danger : p.success;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: color.withValues(alpha: 0.5)),
      ),
      child: Text(text, style: TextStyle(color: color, fontSize: 14)),
    );
  }
}

/// Deletes [profile] from this TV after asking. Whether it was deleted.
Future<bool> confirmRemoveTvRemote(
  BuildContext context,
  TvSourcesController sources,
  TvRemoteProfile profile,
) async {
  final removed = await showDialog<bool>(
    context: context,
    builder: (_) => _TvRemoveRemoteDialog(sources: sources, profile: profile),
  );
  return removed ?? false;
}

class _TvRemoveRemoteDialog extends StatefulWidget {
  const _TvRemoveRemoteDialog({required this.sources, required this.profile});

  final TvSourcesController sources;
  final TvRemoteProfile profile;

  @override
  State<_TvRemoveRemoteDialog> createState() => _TvRemoveRemoteDialogState();
}

class _TvRemoveRemoteDialogState extends State<_TvRemoveRemoteDialog> {
  bool _removing = false;
  String? _error;

  Future<void> _remove() async {
    if (_removing) return;
    setState(() {
      _removing = true;
      _error = null;
    });
    try {
      await widget.sources.deleteProfile(widget.profile.id);
      if (mounted) Navigator.of(context).pop(true);
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _removing = false;
        _error = 'Could not remove it: ${tvErrorText(e)}';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return TvDialogFrame(
      title: 'Remove "${widget.profile.label}" from this TV?',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            'The vault on the server is not touched. The saved login and the '
            'encrypted cache on this TV are deleted.',
            style: TextStyle(color: p.text, fontSize: 15),
          ),
          if (_error != null) ...[
            const SizedBox(height: 14),
            TvMessageBox(text: _error!, isError: true),
          ],
          const SizedBox(height: 22),
          Row(
            mainAxisAlignment: MainAxisAlignment.end,
            children: [
              TvActionButton(
                label: 'Cancel',
                autofocus: true,
                onPressed: () => Navigator.of(context).pop(false),
              ),
              const SizedBox(width: 12),
              TvActionButton(
                label: _removing ? 'Removing…' : 'Remove from TV',
                icon: 'trash-2',
                variant: TvActionVariant.danger,
                onPressed: () => unawaited(_remove()),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

/// Asks for the login of [profile]. `null` if the user went back.
Future<String?> askTvServerSecret(
  BuildContext context,
  TvRemoteProfile profile, {
  required String note,
  required String confirmLabel,
}) => showDialog<String>(
  context: context,
  builder: (_) => _TvServerSecretDialog(
    profile: profile,
    note: note,
    confirmLabel: confirmLabel,
  ),
);

class _TvServerSecretDialog extends StatefulWidget {
  const _TvServerSecretDialog({
    required this.profile,
    required this.note,
    required this.confirmLabel,
  });

  final TvRemoteProfile profile;
  final String note;
  final String confirmLabel;

  @override
  State<_TvServerSecretDialog> createState() => _TvServerSecretDialogState();
}

class _TvServerSecretDialogState extends State<_TvServerSecretDialog> {
  final TextEditingController _secretCtrl = TextEditingController();

  @override
  void dispose() {
    _secretCtrl.clear();
    _secretCtrl.dispose();
    super.dispose();
  }

  void _submit() {
    if (!mounted || _secretCtrl.text.isEmpty) return;
    final secret = _secretCtrl.text;
    _secretCtrl.clear();
    Navigator.of(context).pop(secret);
  }

  @override
  Widget build(BuildContext context) {
    return TvDialogFrame(
      title: 'Server login for "${widget.profile.label}"',
      subtitle: widget.note,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          TvTextField(
            fieldKey: const Key('tv_server_secret_field'),
            controller: _secretCtrl,
            autofocus: true,
            obscureText: true,
            labelText: widget.profile.protocol.secretLabel,
            // The field takes the focus back first.
            onSubmitted: (_) =>
                WidgetsBinding.instance.addPostFrameCallback((_) => _submit()),
          ),
          const SizedBox(height: 22),
          Row(
            mainAxisAlignment: MainAxisAlignment.end,
            children: [
              TvActionButton(
                label: 'Cancel',
                onPressed: () => Navigator.of(context).pop(),
              ),
              const SizedBox(width: 12),
              TvActionButton(
                label: widget.confirmLabel,
                variant: TvActionVariant.primary,
                onPressed: _submit,
              ),
            ],
          ),
        ],
      ),
    );
  }
}

/// Saves the server login on this TV, for which it asks, or deletes it there.
Future<void> switchTvCredentialMode(
  BuildContext context,
  TvSourcesController sources,
  TvRemoteProfile profile,
) async {
  if (profile.credentialMode == TvCredentialMode.savedKeystore) {
    await sources.updateProfileCredentialMode(
      profile.id,
      TvCredentialMode.askEveryTime,
    );
    return;
  }
  final secret = await askTvServerSecret(
    context,
    profile,
    note: 'It is saved on this TV, encrypted with Android Keystore.',
    confirmLabel: 'Save on TV',
  );
  if (secret == null) return;
  await sources.updateProfileCredentialMode(
    profile.id,
    TvCredentialMode.savedKeystore,
    secret: secret,
  );
}

String tvCredentialSwitchLabel(TvRemoteProfile profile) =>
    profile.credentialMode == TvCredentialMode.savedKeystore
    ? 'Switch to Ask every time'
    : 'Switch to Save on TV';

/// SFTP host-key confirmation dialog (`isMismatch == false`) or hard fail-closed
/// refusal dialog (`isMismatch == true`, with no bypass button).
class TvHostKeyDialog extends StatelessWidget {
  const TvHostKeyDialog({super.key, required this.challenge});

  final TvHostKeyChallenge challenge;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final isMismatch = challenge.isMismatch;
    final accent = isMismatch ? p.danger : p.warning;

    return Dialog(
      backgroundColor: p.panel,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: accent, width: 2),
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 620),
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: accent.withValues(alpha: 0.15),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: accent.withValues(alpha: 0.6)),
                ),
                child: Text(
                  isMismatch
                      ? 'SFTP Host Key Changed — Connection Refused'
                      : 'Verify SFTP Server Host Key',
                  style: TextStyle(
                    color: accent,
                    fontSize: 20,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
              const SizedBox(height: 16),
              Text(
                isMismatch
                    ? 'The host key presented by ${challenge.host}:${challenge.port} '
                          'does not match the key pinned for this profile. No credentials '
                          'were sent. Remove and re-add this profile only if you intentionally '
                          'reinstalled the server.'
                    : 'This is the first connection to ${challenge.host}:${challenge.port}. '
                          'Verify this SHA-256 fingerprint on your server before trusting it:',
                style: TextStyle(color: p.text, fontSize: 15),
              ),
              const SizedBox(height: 14),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: p.bg,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: p.line),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Key type: ${challenge.keyType}',
                      style: TextStyle(color: p.muted, fontSize: 13),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      challenge.fingerprintSha256,
                      style: TextStyle(
                        color: p.text,
                        fontFamily: 'monospace',
                        fontSize: 15,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 22),
              Row(
                mainAxisAlignment: MainAxisAlignment.end,
                children: isMismatch
                    ? [
                        TvActionButton(
                          label: 'Close',
                          variant: TvActionVariant.danger,
                          autofocus: true,
                          onPressed: () => Navigator.of(context).pop(false),
                        ),
                      ]
                    : [
                        TvActionButton(
                          label: 'Cancel',
                          onPressed: () => Navigator.of(context).pop(false),
                        ),
                        const SizedBox(width: 12),
                        TvActionButton(
                          label: 'Trust & Pin Key',
                          variant: TvActionVariant.primary,
                          autofocus: true,
                          onPressed: () => Navigator.of(context).pop(true),
                        ),
                      ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}
