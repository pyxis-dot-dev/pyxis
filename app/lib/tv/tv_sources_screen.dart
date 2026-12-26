import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/tv/tv_models.dart';
import 'package:pyxis/tv/tv_theme.dart';

/// Android TV 10-foot home screen showing Remote Vaults (SFTP / WebDAV / S3)
/// and read-only USB Drives.
class TvSourcesScreen extends StatelessWidget {
  const TvSourcesScreen({
    super.key,
    required this.sources,
    required this.onSelectRemote,
    required this.onSelectUsb,
    required this.onOpenSettings,
    this.statusBanner,
  });

  final TvSourcesController sources;
  final ValueChanged<TvRemoteProfile> onSelectRemote;
  final ValueChanged<TvUsbVault> onSelectUsb;
  final VoidCallback onOpenSettings;
  final String? statusBanner;

  Future<void> _openAddRemoteWizard(BuildContext context) async {
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => TvAddRemoteVaultDialog(sources: sources),
    );
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return ListenableBuilder(
      listenable: sources,
      builder: (context, _) {
        final notice = statusBanner ?? sources.notice;
        return TvOverscanScaffold(
          body: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  const PyxisLogo(size: 40),
                  const SizedBox(width: 14),
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Text(
                            'Pyxis TV',
                            style: TextStyle(
                              color: p.text,
                              fontSize: 28,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          const SizedBox(width: 12),
                          TvBadge(
                            label: 'READ-ONLY',
                            color: p.accent.withValues(alpha: 0.16),
                            textColor: p.accent,
                          ),
                        ],
                      ),
                      Text(
                        'Stream encrypted vaults from remote servers or USB drives',
                        style: TextStyle(color: p.muted, fontSize: 14),
                      ),
                    ],
                  ),
                  const Spacer(),
                  TvActionButton(
                    label: sources.scanningUsb ? 'Scanning…' : 'Scan USB',
                    icon: 'refresh-cw',
                    onPressed: sources.scanningUsb
                        ? null
                        : () => unawaited(sources.refreshUsb()),
                  ),
                  const SizedBox(width: 12),
                  TvActionButton(
                    label: 'Settings',
                    icon: 'settings',
                    onPressed: onOpenSettings,
                  ),
                ],
              ),
              if (notice != null && notice.isNotEmpty) ...[
                const SizedBox(height: 16),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 16,
                    vertical: 10,
                  ),
                  decoration: BoxDecoration(
                    color: p.panel2,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: p.accent.withValues(alpha: 0.4)),
                  ),
                  child: Text(
                    notice,
                    style: TextStyle(color: p.text, fontSize: 14),
                  ),
                ),
              ],
              const SizedBox(height: 24),
              Expanded(
                child: ListView(
                  children: [
                    Text(
                      'Remote Vaults',
                      style: TextStyle(
                        color: p.text,
                        fontSize: 22,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      'Pack vaults over SFTP, WebDAV (HTTPS), or S3-compatible storage',
                      style: TextStyle(color: p.muted, fontSize: 14),
                    ),
                    const SizedBox(height: 14),
                    Wrap(
                      spacing: 18,
                      runSpacing: 18,
                      children: [
                        for (var i = 0; i < sources.remoteProfiles.length; i++)
                          _RemoteVaultCard(
                            profile: sources.remoteProfiles[i],
                            autofocus: i == 0,
                            onActivate: () =>
                                onSelectRemote(sources.remoteProfiles[i]),
                          ),
                        _AddRemoteVaultCard(
                          autofocus: sources.remoteProfiles.isEmpty,
                          onActivate: () =>
                              unawaited(_openAddRemoteWizard(context)),
                        ),
                      ],
                    ),
                    const SizedBox(height: 30),
                    Text(
                      'USB Drives',
                      style: TextStyle(
                        color: p.text,
                        fontSize: 22,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      'Local vaults on attached drives — opened strictly read-only',
                      style: TextStyle(color: p.muted, fontSize: 14),
                    ),
                    const SizedBox(height: 14),
                    if (sources.usbVaults.isEmpty)
                      Container(
                        width: double.infinity,
                        padding: const EdgeInsets.all(20),
                        decoration: BoxDecoration(
                          color: p.panel,
                          borderRadius: BorderRadius.circular(12),
                          border: Border.all(color: p.line),
                        ),
                        child: Row(
                          children: [
                            PyxisIcon('disc', size: 28, color: p.muted),
                            const SizedBox(width: 14),
                            Expanded(
                              child: Text(
                                'No USB vaults detected. Attach a USB drive containing a '
                                'vault.pxc or pack vault, then select Scan USB.',
                                style: TextStyle(color: p.muted, fontSize: 15),
                              ),
                            ),
                          ],
                        ),
                      )
                    else
                      Wrap(
                        spacing: 18,
                        runSpacing: 18,
                        children: [
                          for (final vault in sources.usbVaults)
                            _UsbVaultCard(
                              vault: vault,
                              onActivate: () => onSelectUsb(vault),
                            ),
                        ],
                      ),
                  ],
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}

class _RemoteVaultCard extends StatelessWidget {
  const _RemoteVaultCard({
    required this.profile,
    required this.onActivate,
    this.autofocus = false,
  });

  final TvRemoteProfile profile;
  final VoidCallback onActivate;
  final bool autofocus;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final isAsk = profile.credentialMode == TvCredentialMode.askEveryTime;
    return SizedBox(
      width: 340,
      child: TvFocusableCard(
        autofocus: autofocus,
        semanticLabel: '${profile.label} ${profile.protocol.badgeLabel} vault',
        onActivate: onActivate,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: [
                TvBadge(
                  label: profile.protocol.badgeLabel,
                  color: p.accent.withValues(alpha: 0.16),
                  textColor: p.accent,
                ),
                TvBadge(
                  label: profile.credentialMode.shortLabel,
                  color: isAsk
                      ? p.warning.withValues(alpha: 0.16)
                      : p.success.withValues(alpha: 0.16),
                  textColor: isAsk ? p.warning : p.success,
                ),
              ],
            ),
            const SizedBox(height: 12),
            Text(
              profile.label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                color: p.text,
                fontSize: 19,
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 6),
            Text(
              profile.endpointSummary,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(color: p.muted, fontSize: 13),
            ),
          ],
        ),
      ),
    );
  }
}

class _AddRemoteVaultCard extends StatelessWidget {
  const _AddRemoteVaultCard({
    required this.onActivate,
    this.autofocus = false,
  });

  final VoidCallback onActivate;
  final bool autofocus;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return SizedBox(
      width: 340,
      child: TvFocusableCard(
        autofocus: autofocus,
        semanticLabel: 'Add Remote Vault',
        onActivate: onActivate,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Row(
              children: [
                PyxisIcon('plus', size: 22, color: p.accent),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    '+ Add Remote Vault',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      color: p.accent,
                      fontSize: 18,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Text(
              'Connect to SFTP, WebDAV (HTTPS), or S3 storage',
              style: TextStyle(color: p.muted, fontSize: 13),
            ),
          ],
        ),
      ),
    );
  }
}

class _UsbVaultCard extends StatelessWidget {
  const _UsbVaultCard({required this.vault, required this.onActivate});

  final TvUsbVault vault;
  final VoidCallback onActivate;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return SizedBox(
      width: 340,
      child: TvFocusableCard(
        semanticLabel: '${vault.vaultName} USB vault on ${vault.volumeLabel}',
        onActivate: onActivate,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: [
                TvBadge(
                  label: vault.layoutLabel,
                  color: p.panel2,
                  textColor: p.text,
                ),
                TvBadge(
                  label: 'Read-Only',
                  color: p.success.withValues(alpha: 0.16),
                  textColor: p.success,
                ),
              ],
            ),
            const SizedBox(height: 12),
            Text(
              vault.vaultName,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                color: p.text,
                fontSize: 19,
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 6),
            Text(
              vault.volumeLabel,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(color: p.muted, fontSize: 13),
            ),
          ],
        ),
      ),
    );
  }
}

/// Wizard dialog for adding a direct SFTP, WebDAV (HTTPS), or S3 remote vault.
///
/// Supports both credential modes (`savedKeystore` and `askEveryTime`),
/// enforces HTTPS for WebDAV/S3, and displays SFTP host-key confirmation or
/// hard mismatch refusal. Always clears secret text controllers on submit,
/// cancel, and dispose.
class TvAddRemoteVaultDialog extends StatefulWidget {
  const TvAddRemoteVaultDialog({super.key, required this.sources});

  final TvSourcesController sources;

  @override
  State<TvAddRemoteVaultDialog> createState() => _TvAddRemoteVaultDialogState();
}

class _TvAddRemoteVaultDialogState extends State<TvAddRemoteVaultDialog> {
  final TextEditingController _labelCtrl = TextEditingController();
  final TextEditingController _hostCtrl = TextEditingController();
  final TextEditingController _portCtrl = TextEditingController(text: '22');
  final TextEditingController _pathCtrl = TextEditingController(text: '/vault');
  final TextEditingController _bucketCtrl = TextEditingController();
  final TextEditingController _regionCtrl = TextEditingController(
    text: 'us-east-1',
  );
  final TextEditingController _usernameCtrl = TextEditingController();
  final TextEditingController _secretCtrl = TextEditingController();

  TvRemoteProtocol _protocol = TvRemoteProtocol.sftp;
  TvCredentialMode _credentialMode = TvCredentialMode.savedKeystore;
  String? _pinnedHostKeySha256;
  bool _testing = false;
  bool _saving = false;
  String? _error;
  String? _status;

  void _clearSecrets() {
    _secretCtrl.clear();
  }

  @override
  void dispose() {
    _clearSecrets();
    _labelCtrl.dispose();
    _hostCtrl.dispose();
    _portCtrl.dispose();
    _pathCtrl.dispose();
    _bucketCtrl.dispose();
    _regionCtrl.dispose();
    _usernameCtrl.dispose();
    _secretCtrl.dispose();
    super.dispose();
  }

  String? _validateDraft() {
    if (_labelCtrl.text.trim().isEmpty) {
      return 'Enter a display name for this remote vault.';
    }
    final endpointErr = validateRemoteEndpoint(_protocol, _hostCtrl.text);
    if (endpointErr != null) return endpointErr;
    if (_protocol == TvRemoteProtocol.sftp) {
      final port = int.tryParse(_portCtrl.text.trim());
      if (port == null || port < 1 || port > 65535) {
        return 'Enter a valid SFTP port between 1 and 65535.';
      }
    }
    if (_protocol == TvRemoteProtocol.s3 && _bucketCtrl.text.trim().isEmpty) {
      return 'Enter an S3 bucket name.';
    }
    if (_usernameCtrl.text.trim().isEmpty) {
      return _protocol == TvRemoteProtocol.s3
          ? 'Enter an S3 Access Key ID.'
          : 'Enter a server username.';
    }
    return null;
  }

  TvRemoteProfile _buildProfile() {
    final id = 'remote-${DateTime.now().microsecondsSinceEpoch}';
    final parsedPort = _protocol == TvRemoteProtocol.sftp
        ? int.tryParse(_portCtrl.text.trim()) ?? 22
        : null;
    return TvRemoteProfile(
      id: id,
      label: _labelCtrl.text.trim(),
      protocol: _protocol,
      host: _hostCtrl.text.trim(),
      port: parsedPort,
      username: _usernameCtrl.text.trim(),
      remotePath: _pathCtrl.text.trim(),
      bucket: _protocol == TvRemoteProtocol.s3 ? _bucketCtrl.text.trim() : null,
      region: _protocol == TvRemoteProtocol.s3 ? _regionCtrl.text.trim() : null,
      pinnedHostKeySha256: _protocol == TvRemoteProtocol.sftp
          ? _pinnedHostKeySha256
          : null,
      credentialMode: _credentialMode,
    );
  }

  Future<void> _testConnection() async {
    final err = _validateDraft();
    if (err != null) {
      setState(() {
        _error = err;
        _status = null;
      });
      return;
    }

    final draft = _buildProfile();
    final secret = _credentialMode == TvCredentialMode.savedKeystore
        ? _secretCtrl.text
        : null;

    setState(() {
      _testing = true;
      _error = null;
      _status = null;
    });

    try {
      final result = await widget.sources.testConnection(draft, secret: secret);
      if (!mounted) return;
      final challenge = result.hostKeyChallenge;
      if (challenge != null) {
        final accepted = await showDialog<bool>(
          context: context,
          barrierDismissible: false,
          builder: (_) => TvHostKeyDialog(challenge: challenge),
        );
        if (!mounted) return;
        if (accepted == true && !challenge.isMismatch) {
          setState(() {
            _pinnedHostKeySha256 = challenge.fingerprintSha256;
            _status = 'SFTP host key verified and pinned.';
            _error = null;
          });
        } else if (challenge.isMismatch) {
          setState(() {
            _error =
                'Connection refused: SFTP host key changed (host-key-changed).';
            _status = null;
          });
        } else {
          setState(() {
            _error = 'SFTP host key was not trusted.';
            _status = null;
          });
        }
        return;
      }

      if (result.ok) {
        setState(() {
          _status = result.message ?? 'Connection verified.';
          _error = null;
        });
      } else {
        setState(() {
          _error = result.message ?? 'Connection test failed.';
          _status = null;
        });
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = 'Connection test failed: $e';
        _status = null;
      });
    } finally {
      if (mounted) setState(() => _testing = false);
    }
  }

  Future<void> _save() async {
    final err = _validateDraft();
    if (err != null) {
      setState(() {
        _error = err;
        _status = null;
      });
      return;
    }
    if (_credentialMode == TvCredentialMode.savedKeystore &&
        _secretCtrl.text.isEmpty) {
      setState(() {
        _error =
            'Enter the server secret to save, or choose "Ask every time".';
        _status = null;
      });
      return;
    }

    final profile = _buildProfile();
    final secret = _credentialMode == TvCredentialMode.savedKeystore
        ? _secretCtrl.text
        : null;
    _clearSecrets();

    setState(() {
      _saving = true;
      _error = null;
    });

    try {
      await widget.sources.saveProfile(profile, secret: secret);
      if (mounted) Navigator.of(context).pop();
    } catch (e) {
      if (mounted) {
        setState(() {
          _saving = false;
          _error = 'Could not save profile: $e';
        });
      }
    }
  }

  void _cancel() {
    _clearSecrets();
    Navigator.of(context).pop();
  }

  String get _secretFieldLabel => switch (_protocol) {
    TvRemoteProtocol.sftp => 'SSH Password or Key Passphrase',
    TvRemoteProtocol.webdav => 'WebDAV Password',
    TvRemoteProtocol.s3 => 'S3 Secret Access Key',
  };

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final busy = _testing || _saving;

    return Dialog(
      backgroundColor: p.panel,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: p.line, width: 1.5),
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 780, maxHeight: 920),
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'Add Remote Vault',
                style: TextStyle(
                  color: p.text,
                  fontSize: 24,
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 6),
              Text(
                'Read-only access to a remote pack vault. Use a dedicated read-only account.',
                style: TextStyle(color: p.muted, fontSize: 14),
              ),
              const SizedBox(height: 16),
              Flexible(
                child: SingleChildScrollView(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'Protocol',
                        style: TextStyle(
                          color: p.text,
                          fontWeight: FontWeight.w600,
                          fontSize: 15,
                        ),
                      ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 10,
                  runSpacing: 10,
                  children: [
                    for (final proto in TvRemoteProtocol.values)
                      TvActionButton(
                        label: proto.label,
                        compact: true,
                        selected: _protocol == proto,
                        onPressed: busy
                            ? null
                            : () {
                                setState(() {
                                  _protocol = proto;
                                  _error = null;
                                  _status = null;
                                  if (proto != TvRemoteProtocol.sftp) {
                                    _pinnedHostKeySha256 = null;
                                  }
                                });
                              },
                      ),
                  ],
                ),
                const SizedBox(height: 16),
                TextField(
                  key: const Key('tv_remote_label_field'),
                  controller: _labelCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Vault Name',
                    hintText: 'e.g. Home NAS Photos',
                  ),
                ),
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      flex: 3,
                      child: TextField(
                        key: const Key('tv_remote_host_field'),
                        controller: _hostCtrl,
                        decoration: InputDecoration(
                          labelText: _protocol == TvRemoteProtocol.sftp
                              ? 'SFTP Host'
                              : 'HTTPS Endpoint URL',
                          hintText: _protocol == TvRemoteProtocol.sftp
                              ? 'nas.example.com'
                              : 'https://nas.example.com/dav',
                        ),
                      ),
                    ),
                    if (_protocol == TvRemoteProtocol.sftp) ...[
                      const SizedBox(width: 12),
                      Expanded(
                        child: TextField(
                          key: const Key('tv_remote_port_field'),
                          controller: _portCtrl,
                          keyboardType: TextInputType.number,
                          decoration: const InputDecoration(labelText: 'Port'),
                        ),
                      ),
                    ],
                  ],
                ),
                const SizedBox(height: 12),
                if (_protocol == TvRemoteProtocol.s3) ...[
                  Row(
                    children: [
                      Expanded(
                        flex: 2,
                        child: TextField(
                          key: const Key('tv_remote_bucket_field'),
                          controller: _bucketCtrl,
                          decoration: const InputDecoration(
                            labelText: 'Bucket',
                            hintText: 'my-pyxis-vault',
                          ),
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: TextField(
                          key: const Key('tv_remote_region_field'),
                          controller: _regionCtrl,
                          decoration: const InputDecoration(
                            labelText: 'Region',
                            hintText: 'us-east-1',
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 12),
                ],
                TextField(
                  key: const Key('tv_remote_path_field'),
                  controller: _pathCtrl,
                  decoration: InputDecoration(
                    labelText: _protocol == TvRemoteProtocol.s3
                        ? 'Prefix (optional)'
                        : 'Remote Vault Path',
                    hintText: _protocol == TvRemoteProtocol.s3
                        ? 'vaults/family'
                        : '/vaults/family',
                  ),
                ),
                const SizedBox(height: 12),
                TextField(
                  key: const Key('tv_remote_username_field'),
                  controller: _usernameCtrl,
                  decoration: InputDecoration(
                    labelText: _protocol == TvRemoteProtocol.s3
                        ? 'Access Key ID'
                        : 'Username',
                  ),
                ),
                const SizedBox(height: 16),
                Text(
                  'Server Credential Storage',
                  style: TextStyle(
                    color: p.text,
                    fontWeight: FontWeight.w600,
                    fontSize: 15,
                  ),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 10,
                  runSpacing: 10,
                  children: [
                    for (final mode in TvCredentialMode.values)
                      TvActionButton(
                        label: mode.label,
                        compact: true,
                        selected: _credentialMode == mode,
                        onPressed: busy
                            ? null
                            : () {
                                setState(() {
                                  _credentialMode = mode;
                                  if (mode == TvCredentialMode.askEveryTime) {
                                    _clearSecrets();
                                  }
                                });
                              },
                      ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  _credentialMode.description,
                  style: TextStyle(color: p.muted, fontSize: 13),
                ),
                const SizedBox(height: 12),
                if (_credentialMode == TvCredentialMode.savedKeystore)
                  TextField(
                    key: const Key('tv_remote_secret_field'),
                    controller: _secretCtrl,
                    obscureText: true,
                    enableSuggestions: false,
                    autocorrect: false,
                    decoration: InputDecoration(
                      labelText: _secretFieldLabel,
                      hintText: 'Encrypted with Android Keystore',
                    ),
                  )
                else
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: p.panel2,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: p.line),
                    ),
                    child: Text(
                      'No server secret will be saved on this TV. You will be asked '
                      'for it each time you unlock this vault.',
                      style: TextStyle(color: p.muted, fontSize: 13),
                    ),
                  ),
                if (_pinnedHostKeySha256 != null) ...[
                  const SizedBox(height: 12),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: p.success.withValues(alpha: 0.12),
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(
                        color: p.success.withValues(alpha: 0.5),
                      ),
                    ),
                    child: Text(
                      'Pinned SFTP host key: $_pinnedHostKeySha256',
                      style: TextStyle(
                        color: p.success,
                        fontSize: 13,
                        fontFamily: 'monospace',
                      ),
                    ),
                  ),
                ],
                if (_status != null) ...[
                  const SizedBox(height: 12),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: p.success.withValues(alpha: 0.14),
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(
                        color: p.success.withValues(alpha: 0.5),
                      ),
                    ),
                    child: Text(
                      _status!,
                      style: TextStyle(color: p.success, fontSize: 14),
                    ),
                  ),
                ],
                    if (_error != null) ...[
                      const SizedBox(height: 12),
                      Container(
                        width: double.infinity,
                        padding: const EdgeInsets.all(10),
                        decoration: BoxDecoration(
                          color: p.danger.withValues(alpha: 0.14),
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(
                            color: p.danger.withValues(alpha: 0.5),
                          ),
                        ),
                        child: Text(
                          _error!,
                          style: TextStyle(color: p.danger, fontSize: 14),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
              ),
              const SizedBox(height: 18),
              Wrap(
                spacing: 12,
                runSpacing: 10,
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  TvActionButton(
                    label: _testing ? 'Testing…' : 'Test connection',
                    icon: 'shield-check',
                    onPressed: busy ? null : () => unawaited(_testConnection()),
                  ),
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      TvActionButton(
                        label: 'Cancel',
                        onPressed: busy ? null : _cancel,
                      ),
                      const SizedBox(width: 12),
                      TvActionButton(
                        label: _saving ? 'Saving…' : 'Save Vault',
                        variant: TvActionVariant.primary,
                        onPressed: busy ? null : () => unawaited(_save()),
                      ),
                    ],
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
