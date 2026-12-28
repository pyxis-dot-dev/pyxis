import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/tv/tv_dialogs.dart';
import 'package:pyxis/tv/tv_models.dart';
import 'package:pyxis/tv/tv_theme.dart';

/// What [TvVaultActionsDialog] leaves to the screen behind it.
enum TvVaultAction { open, edit }

/// Everything that can be done with one vault on the Sources screen. A vault on
/// a USB drive can only be looked at: nothing on a TV changes or deletes it.
class TvVaultActionsDialog extends StatefulWidget {
  const TvVaultActionsDialog({
    super.key,
    required this.sources,
    required this.source,
  });

  final TvSourcesController sources;
  final TvVaultSource source;

  @override
  State<TvVaultActionsDialog> createState() => _TvVaultActionsDialogState();
}

class _TvVaultActionsDialogState extends State<TvVaultActionsDialog> {
  bool _busy = false;
  bool _testing = false;
  String? _status;
  String? _error;
  FfiFolderInfo? _usbInfo;

  @override
  void dispose() {
    if (_testing) widget.sources.cancelTest();
    super.dispose();
  }

  void _close([TvVaultAction? action]) {
    if (!_busy) Navigator.of(context).pop(action);
  }

  /// The buttons stay enabled meanwhile, so that none of them loses the focus.
  Future<void> _run(Future<void> Function() action) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _status = null;
      _error = null;
    });
    try {
      await action();
    } catch (e) {
      if (!mounted) return;
      final cancelled = e is FfiError && e.code == 'cancelled';
      setState(() {
        if (cancelled) {
          _status = 'Connection test cancelled.';
        } else {
          _error = tvErrorText(e);
        }
      });
    } finally {
      if (mounted) setState(() => _busy = _testing = false);
    }
  }

  Future<void> _test(TvRemoteProfile profile) async {
    String? secret;
    if (profile.credentialMode == TvCredentialMode.askEveryTime) {
      secret = await askTvServerSecret(
        context,
        profile,
        note: 'It is only used for this test, and not saved.',
        confirmLabel: 'Test connection',
      );
      if (secret == null || !mounted) return;
    }
    setState(() => _testing = true);
    var result = await widget.sources.testConnection(profile, secret: secret);
    final challenge = result.hostKeyChallenge;
    if (challenge != null) {
      if (!mounted) return;
      final accepted = await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (_) => TvHostKeyDialog(challenge: challenge),
      );
      if (!mounted) return;
      if (accepted != true || challenge.isMismatch) {
        setState(
          () => _error = challenge.isMismatch
              ? 'Connection refused: SFTP host key changed (host-key-changed).'
              : 'SFTP host key was not trusted.',
        );
        return;
      }
      final pinned = profile.copyWith(
        pinnedHostKeySha256: challenge.fingerprintSha256,
      );
      await widget.sources.saveProfile(pinned);
      result = await widget.sources.testConnection(pinned, secret: secret);
    }
    if (!mounted) return;
    setState(() {
      if (result.ok) {
        _status = result.message ?? 'Connection verified.';
      } else {
        _error = result.message ?? 'Connection test failed.';
      }
    });
  }

  Future<void> _switchMode(TvRemoteProfile profile) async {
    await switchTvCredentialMode(context, widget.sources, profile);
    if (!mounted) return;
    final now = widget.sources.profileById(profile.id)?.credentialMode;
    if (now == null || now == profile.credentialMode) return;
    setState(
      () => _status = now == TvCredentialMode.savedKeystore
          ? 'The server login is saved on this TV.'
          : 'The saved server login was deleted from this TV.',
    );
  }

  Future<void> _togglePinned(TvRemoteProfile profile) async {
    await widget.sources.setProfilePinned(profile.id, !profile.pinned);
    if (mounted) Navigator.of(context).pop();
  }

  Future<void> _remove(TvRemoteProfile profile) async {
    final removed = await confirmRemoveTvRemote(
      context,
      widget.sources,
      profile,
    );
    if (removed && mounted) Navigator.of(context).pop();
  }

  Future<void> _showUsbInfo(TvUsbVault vault) async {
    final info = await widget.sources.usbVaultInfo(vault);
    if (!mounted) return;
    setState(() {
      if (info?.kind == 'vault') {
        _usbInfo = info;
      } else {
        _error = 'This vault can not be read any more. Is the drive attached?';
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: widget.sources,
      builder: (context, _) {
        final saved = widget.source.remote;
        final remote = saved == null
            ? null
            : widget.sources.profileById(saved.id) ?? saved;
        final source = remote == null
            ? widget.source
            : TvVaultSource.remote(remote);
        final buttons = remote != null
            ? _remoteButtons(remote)
            : _usbButtons(source.usb!);
        final message = _error ?? _status;
        return TvDialogFrame(
          title: source.displayName,
          subtitle: source.subtitle,
          message: message == null
              ? null
              : TvMessageBox(text: message, isError: _error != null),
          onBack: _testing ? widget.sources.cancelTest : _close,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              for (final (i, button) in buttons.indexed) ...[
                if (i > 0) const SizedBox(height: 8),
                button,
              ],
              if (_usbInfo != null) ...[
                const SizedBox(height: 14),
                _UsbVaultInfo(vault: source.usb!, info: _usbInfo!),
              ],
            ],
          ),
        );
      },
    );
  }

  List<Widget> _remoteButtons(TvRemoteProfile profile) => [
    TvActionButton(
      label: 'Open',
      icon: 'play',
      compact: true,
      autofocus: true,
      onPressed: () => _close(TvVaultAction.open),
    ),
    TvActionButton(
      label: 'Edit connection…',
      icon: 'pencil',
      compact: true,
      onPressed: () => _close(TvVaultAction.edit),
    ),
    TvActionButton(
      label: _testing ? 'Testing… (cancel)' : 'Test connection',
      icon: 'shield-check',
      compact: true,
      onPressed: _testing
          ? widget.sources.cancelTest
          : () => unawaited(_run(() => _test(profile))),
    ),
    TvActionButton(
      label: tvCredentialSwitchLabel(profile),
      icon: 'lock',
      compact: true,
      onPressed: () => unawaited(_run(() => _switchMode(profile))),
    ),
    TvActionButton(
      label: profile.pinned ? 'Unpin' : 'Pin to front',
      icon: 'arrow-up-down',
      compact: true,
      onPressed: () => unawaited(_run(() => _togglePinned(profile))),
    ),
    TvActionButton(
      label: 'Remove…',
      icon: 'trash-2',
      variant: TvActionVariant.danger,
      compact: true,
      onPressed: () => unawaited(_run(() => _remove(profile))),
    ),
  ];

  List<Widget> _usbButtons(TvUsbVault vault) => [
    TvActionButton(
      label: 'Open read-only',
      icon: 'play',
      compact: true,
      autofocus: true,
      onPressed: () => _close(TvVaultAction.open),
    ),
    TvActionButton(
      label: 'Vault info',
      icon: 'info',
      compact: true,
      onPressed: () => unawaited(_run(() => _showUsbInfo(vault))),
    ),
  ];
}

class _UsbVaultInfo extends StatelessWidget {
  const _UsbVaultInfo({required this.vault, required this.info});

  final TvUsbVault vault;
  final FfiFolderInfo info;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final rows = [
      ('Volume', vault.volumeLabel),
      ('Layout', vault.layoutLabel),
      ('Keyfile', info.requiresKeyfile ? 'Needed to unlock' : 'Not needed'),
      ('Recovery key', info.hasRecoveryKey ? 'Yes' : 'No'),
    ];
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: p.panel2,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: p.line),
      ),
      child: Column(
        children: [
          for (final (name, value) in rows)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 3),
              child: Row(
                children: [
                  SizedBox(
                    width: 130,
                    child: Text(
                      name,
                      style: TextStyle(color: p.muted, fontSize: 14),
                    ),
                  ),
                  Expanded(
                    child: Text(
                      value,
                      style: TextStyle(color: p.text, fontSize: 14),
                    ),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }
}
