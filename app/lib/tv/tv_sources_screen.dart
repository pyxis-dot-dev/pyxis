import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/tv/tv_dialogs.dart';
import 'package:pyxis/tv/tv_models.dart';
import 'package:pyxis/tv/tv_theme.dart';
import 'package:pyxis/tv/tv_vault_actions.dart';

/// Android TV 10-foot home screen showing Remote Vaults (SFTP / WebDAV / S3)
/// and read-only USB Drives.
///
/// OK opens a vault. Holding OK, the Menu key, or OK while "Manage" is on shows
/// what else can be done with it.
class TvSourcesScreen extends StatefulWidget {
  const TvSourcesScreen({
    super.key,
    required this.sources,
    required this.onSelectRemote,
    required this.onSelectUsb,
    required this.onOpenSettings,
    this.statusBanner,
    this.opening,
    this.onCancelOpening,
    this.error,
  });

  final TvSourcesController sources;
  final ValueChanged<TvRemoteProfile> onSelectRemote;
  final ValueChanged<TvUsbVault> onSelectUsb;
  final VoidCallback onOpenSettings;
  final String? statusBanner;

  /// The vault that is being opened. A server can take a while to answer.
  final String? opening;
  final VoidCallback? onCancelOpening;

  /// Why the last vault could not be opened.
  final PyxisUiError? error;

  @override
  State<TvSourcesScreen> createState() => _TvSourcesScreenState();
}

class _TvSourcesScreenState extends State<TvSourcesScreen> {
  static const String _addCard = 'add';

  final Map<String, FocusNode> _cardFocus = {};
  bool _managing = false;

  TvSourcesController get sources => widget.sources;

  /// The cards as they are on the screen.
  List<String> get _cards => [
    for (final profile in sources.remoteProfiles) _remoteCard(profile),
    _addCard,
    for (final vault in sources.usbVaults) _usbCard(vault),
  ];

  static String _remoteCard(TvRemoteProfile profile) => 'remote/${profile.id}';
  static String _usbCard(TvUsbVault vault) => 'usb/${vault.vaultPath}';

  FocusNode _focusOf(String card) =>
      _cardFocus.putIfAbsent(card, () => FocusNode(debugLabel: card));

  @override
  void dispose() {
    for (final node in _cardFocus.values) {
      node.dispose();
    }
    super.dispose();
  }

  Future<void> _openRemoteForm([TvRemoteProfile? existing]) async {
    await Navigator.of(context).push<void>(
      MaterialPageRoute<void>(
        builder: (_) =>
            TvAddRemoteVaultDialog(sources: sources, existing: existing),
      ),
    );
  }

  Future<void> _showActions(TvVaultSource source) async {
    final remote = source.remote;
    final card = remote != null ? _remoteCard(remote) : _usbCard(source.usb!);
    final place = _cards.indexOf(card);
    final action = await showDialog<TvVaultAction>(
      context: context,
      builder: (_) => TvVaultActionsDialog(sources: sources, source: source),
    );
    if (!mounted) return;
    final now = remote == null ? null : sources.profileById(remote.id);
    if (action == TvVaultAction.open) {
      if (now != null) return widget.onSelectRemote(now);
      if (source.usb != null) return widget.onSelectUsb(source.usb!);
    }
    if (action == TvVaultAction.edit && now != null) {
      await _openRemoteForm(now);
    }
    _focusCard(card, place);
  }

  /// Focuses [card], or the one that is in its place if it was removed.
  void _focusCard(String card, int place) {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      final cards = _cards;
      final target = cards.contains(card)
          ? card
          : cards[place.clamp(0, cards.length - 1)];
      _focusOf(target).requestFocus();
    });
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return ListenableBuilder(
      listenable: sources,
      builder: (context, _) {
        final notice = widget.statusBanner ?? sources.notice;
        final opening = widget.opening;
        final error = widget.error;
        final hasVaults =
            sources.remoteProfiles.isNotEmpty || sources.usbVaults.isNotEmpty;
        final managing = _managing && hasVaults;
        final screen = TvOverscanScaffold(
          body: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  const PyxisLogo(size: 40),
                  const SizedBox(width: 14),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Flexible(
                              child: Text(
                                'Pyxis TV',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  color: p.text,
                                  fontSize: 28,
                                  fontWeight: FontWeight.w700,
                                ),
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
                          managing
                              ? 'Choose the vault that you want to manage'
                              : 'Stream encrypted vaults from remote servers or USB drives',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(color: p.muted, fontSize: 14),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 12),
                  TvActionButton(
                    label: managing ? 'Done' : 'Manage',
                    icon: 'sliders-horizontal',
                    selected: managing,
                    onPressed: hasVaults
                        ? () => setState(() => _managing = !managing)
                        : null,
                  ),
                  const SizedBox(width: 12),
                  TvActionButton(
                    label: sources.scanningUsb ? 'Scanning…' : 'Scan USB',
                    icon: 'refresh-cw',
                    onPressed: sources.scanningUsb
                        ? null
                        : () => unawaited(sources.scanUsb()),
                  ),
                  const SizedBox(width: 12),
                  TvActionButton(
                    label: 'Settings',
                    icon: 'settings',
                    onPressed: widget.onOpenSettings,
                  ),
                ],
              ),
              if (opening != null) ...[
                const SizedBox(height: 16),
                _OpeningPanel(name: opening, onCancel: widget.onCancelOpening),
              ] else if (error != null) ...[
                const SizedBox(height: 16),
                PyxisErrorBanner(error: error),
              ] else if (notice != null && notice.isNotEmpty) ...[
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
                        for (final (i, profile)
                            in sources.remoteProfiles.indexed)
                          _RemoteVaultCard(
                            key: ValueKey(_remoteCard(profile)),
                            profile: profile,
                            focusNode: _focusOf(_remoteCard(profile)),
                            autofocus: i == 0,
                            managing: managing,
                            onOpen: () => widget.onSelectRemote(profile),
                            onMenu: () => unawaited(
                              _showActions(TvVaultSource.remote(profile)),
                            ),
                          ),
                        _AddRemoteVaultCard(
                          key: const ValueKey(_addCard),
                          focusNode: _focusOf(_addCard),
                          autofocus: sources.remoteProfiles.isEmpty,
                          onActivate: () => unawaited(_openRemoteForm()),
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
                              key: ValueKey(_usbCard(vault)),
                              vault: vault,
                              focusNode: _focusOf(_usbCard(vault)),
                              managing: managing,
                              onOpen: () => widget.onSelectUsb(vault),
                              onMenu: () => unawaited(
                                _showActions(TvVaultSource.usb(vault)),
                              ),
                            ),
                        ],
                      ),
                  ],
                ),
              ),
            ],
          ),
        );
        return _BackKey(
          onBack: managing ? () => setState(() => _managing = false) : null,
          child: screen,
        );
      },
    );
  }
}

/// Shown while a vault opens. Has the focus, so that OK and Back cancel, and
/// gives it back to the vault's card.
class _OpeningPanel extends StatefulWidget {
  const _OpeningPanel({required this.name, required this.onCancel});

  final String name;
  final VoidCallback? onCancel;

  @override
  State<_OpeningPanel> createState() => _OpeningPanelState();
}

class _OpeningPanelState extends State<_OpeningPanel> {
  final FocusNode _cancelFocus = FocusNode(debugLabel: 'Cancel opening');
  final FocusNode? _before = FocusManager.instance.primaryFocus;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _cancelFocus.requestFocus();
    });
  }

  @override
  void dispose() {
    final before = _before;
    if (_cancelFocus.hasFocus && before?.context != null) {
      before!.requestFocus();
    }
    _cancelFocus.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Focus(
      canRequestFocus: false,
      skipTraversal: true,
      onKeyEvent: (_, event) {
        if (event is KeyDownEvent && isTvBackKey(event.logicalKey)) {
          widget.onCancel?.call();
          return KeyEventResult.handled;
        }
        return KeyEventResult.ignored;
      },
      child: Container(
        width: double.infinity,
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
        decoration: BoxDecoration(
          color: p.panel2,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: p.accent.withValues(alpha: 0.4)),
        ),
        child: Row(
          children: [
            Expanded(
              child: Text(
                'Opening "${widget.name}"…',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(color: p.text, fontSize: 14),
              ),
            ),
            const SizedBox(width: 12),
            TvActionButton(
              focusNode: _cancelFocus,
              label: 'Cancel',
              compact: true,
              onPressed: widget.onCancel,
            ),
          ],
        ),
      ),
    );
  }
}

/// Runs [onBack], if there is one, instead of leaving the app: for the Back key
/// and for the Back of Android.
class _BackKey extends StatelessWidget {
  const _BackKey({required this.onBack, required this.child});

  final VoidCallback? onBack;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    return PopScope(
      canPop: onBack == null,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) onBack?.call();
      },
      child: Focus(
        canRequestFocus: false,
        skipTraversal: true,
        onKeyEvent: (_, event) {
          if (onBack != null &&
              event is KeyDownEvent &&
              isTvBackKey(event.logicalKey)) {
            onBack!();
            return KeyEventResult.handled;
          }
          return KeyEventResult.ignored;
        },
        child: child,
      ),
    );
  }
}

class _RemoteVaultCard extends StatelessWidget {
  const _RemoteVaultCard({
    super.key,
    required this.profile,
    required this.focusNode,
    required this.managing,
    required this.onOpen,
    required this.onMenu,
    this.autofocus = false,
  });

  final TvRemoteProfile profile;
  final FocusNode focusNode;
  final bool managing;
  final VoidCallback onOpen;
  final VoidCallback onMenu;
  final bool autofocus;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final isAsk = profile.credentialMode == TvCredentialMode.askEveryTime;
    return SizedBox(
      width: 340,
      child: TvFocusableCard(
        focusNode: focusNode,
        autofocus: autofocus,
        semanticLabel: '${profile.label} ${profile.protocol.badgeLabel} vault',
        onActivate: managing ? onMenu : onOpen,
        onMenu: onMenu,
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
                if (profile.pinned)
                  TvBadge(
                    label: 'Pinned',
                    color: p.panel2,
                    textColor: p.text,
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
    super.key,
    required this.onActivate,
    required this.focusNode,
    this.autofocus = false,
  });

  final VoidCallback onActivate;
  final FocusNode focusNode;
  final bool autofocus;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return SizedBox(
      width: 340,
      child: TvFocusableCard(
        focusNode: focusNode,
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
  const _UsbVaultCard({
    super.key,
    required this.vault,
    required this.focusNode,
    required this.managing,
    required this.onOpen,
    required this.onMenu,
  });

  final TvUsbVault vault;
  final FocusNode focusNode;
  final bool managing;
  final VoidCallback onOpen;
  final VoidCallback onMenu;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return SizedBox(
      width: 340,
      child: TvFocusableCard(
        focusNode: focusNode,
        semanticLabel: '${vault.vaultName} USB vault on ${vault.volumeLabel}',
        onActivate: managing ? onMenu : onOpen,
        onMenu: onMenu,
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

enum _SftpAuthMethod {
  password('Password'),
  tvGeneratedKey('Generate TV SSH Key'),
  importKey('SSH Key (USB / Paste)');

  const _SftpAuthMethod(this.label);
  final String label;
}

/// Full-screen 10-foot wizard for adding a direct SFTP, WebDAV (HTTPS), or S3
/// remote vault, or for changing the [existing] one. Its saved login can be
/// kept, but is never shown.
///
/// Uses Leanback two-stage [TvTextField] inputs so D-pad Up/Down glides cleanly
/// through every field without popping up the soft keyboard or bouncing back to
/// the top. Supports password and SSH key auth (TV-generated ECDSA P-384 key kept
/// in Rust/Keystore, USB keyfile staged directly in Rust, or pasted PEM key
/// with optional passphrase), enforces HTTPS for WebDAV/S3, and displays SFTP
/// host-key confirmation or hard mismatch refusal.
class TvAddRemoteVaultDialog extends StatefulWidget {
  const TvAddRemoteVaultDialog({
    super.key,
    required this.sources,
    this.existing,
  });

  final TvSourcesController sources;
  final TvRemoteProfile? existing;

  @override
  State<TvAddRemoteVaultDialog> createState() => _TvAddRemoteVaultDialogState();
}

class _TvAddRemoteVaultDialogState extends State<TvAddRemoteVaultDialog> {
  late final TvRemoteProfile? _existing = widget.existing;
  late final String _draftProfileId =
      _existing?.id ?? generateDirectProfileId();

  late final TextEditingController _labelCtrl = TextEditingController(
    text: _existing?.label,
  );
  late final TextEditingController _hostCtrl = TextEditingController(
    text: _existing?.host,
  );
  late final TextEditingController _portCtrl = TextEditingController(
    text: '${_existing?.port ?? 22}',
  );
  late final TextEditingController _pathCtrl = TextEditingController(
    text: _existing?.remotePath ?? '/vault',
  );
  late final TextEditingController _bucketCtrl = TextEditingController(
    text: _existing?.bucket,
  );
  late final TextEditingController _regionCtrl = TextEditingController(
    text: _existing?.region ?? 'us-east-1',
  );
  late final TextEditingController _usernameCtrl = TextEditingController(
    text: _existing?.username,
  );
  final TextEditingController _secretCtrl = TextEditingController();
  final TextEditingController _pemKeyCtrl = TextEditingController();
  final TextEditingController _keyPassphraseCtrl = TextEditingController();
  final ScrollController _scrollCtrl = ScrollController();
  final FocusNode _testBtnFocus = FocusNode(debugLabel: 'Test connection');
  final FocusNode _saveBtnFocus = FocusNode(debugLabel: 'Save Vault');

  late TvRemoteProtocol _protocol =
      _existing?.protocol ?? TvRemoteProtocol.sftp;
  _SftpAuthMethod _sftpAuth = _SftpAuthMethod.password;
  late TvCredentialMode _credentialMode =
      _existing?.credentialMode ?? TvCredentialMode.savedKeystore;

  /// The host key that was pinned, and for which address.
  late String? _pinnedHostKeySha256 = _existing?.pinnedHostKeySha256;
  late String _pinnedAddress;
  String? _generatedPublicKey;
  String? _stagedUsbKeySummary;
  String? _stagedUsbKeyFileName;
  bool _generatingKey = false;
  bool _loadingUsbKey = false;
  bool _testing = false;
  bool _saving = false;
  bool _saved = false;
  String? _error;
  String? _status;

  String get _address =>
      '${_hostCtrl.text.trim().toLowerCase()}:${_portCtrl.text.trim()}';

  String? get _hostKey =>
      _pinnedAddress == _address ? _pinnedHostKeySha256 : null;

  /// Whether an empty login field stands for the login that is saved already.
  /// Rust refuses that if the login would go to another server or user.
  bool get _canKeepLogin =>
      _existing?.credentialMode == TvCredentialMode.savedKeystore &&
      (_protocol != TvRemoteProtocol.sftp ||
          _sftpAuth == _SftpAuthMethod.password);

  bool get _hasStagedRustKey =>
      (_sftpAuth == _SftpAuthMethod.tvGeneratedKey &&
          _generatedPublicKey != null) ||
      (_sftpAuth == _SftpAuthMethod.importKey && _stagedUsbKeySummary != null);

  @override
  void initState() {
    super.initState();
    _pinnedAddress = _address;
  }

  void _clearSecrets({bool discardStaged = false}) {
    _secretCtrl.clear();
    _pemKeyCtrl.clear();
    _keyPassphraseCtrl.clear();
    if (discardStaged) {
      widget.sources.discardStagedCredential(_draftProfileId);
      _generatedPublicKey = null;
      _stagedUsbKeySummary = null;
      _stagedUsbKeyFileName = null;
    }
  }

  @override
  void dispose() {
    if (_testing) widget.sources.cancelTest();
    _clearSecrets(discardStaged: !_saved);
    _labelCtrl.dispose();
    _hostCtrl.dispose();
    _portCtrl.dispose();
    _pathCtrl.dispose();
    _bucketCtrl.dispose();
    _regionCtrl.dispose();
    _usernameCtrl.dispose();
    _secretCtrl.dispose();
    _pemKeyCtrl.dispose();
    _keyPassphraseCtrl.dispose();
    _scrollCtrl.dispose();
    _testBtnFocus.dispose();
    _saveBtnFocus.dispose();
    super.dispose();
  }

  void _focusAfterFrame(FocusNode target) {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      if (target.canRequestFocus) {
        target.requestFocus();
      }
    });
  }

  void _scrollToBottomBanner() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !_scrollCtrl.hasClients) return;
      _scrollCtrl.animateTo(
        _scrollCtrl.position.maxScrollExtent,
        duration: const Duration(milliseconds: 180),
        curve: Curves.easeOutCubic,
      );
    });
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
    final parsedPort = _protocol == TvRemoteProtocol.sftp
        ? int.tryParse(_portCtrl.text.trim()) ?? 22
        : (_protocol == _existing?.protocol ? _existing?.port : null);
    return TvRemoteProfile(
      id: _draftProfileId,
      label: _labelCtrl.text.trim(),
      protocol: _protocol,
      host: _hostCtrl.text.trim(),
      port: parsedPort,
      username: _usernameCtrl.text.trim(),
      remotePath: _pathCtrl.text.trim(),
      bucket: _protocol == TvRemoteProtocol.s3 ? _bucketCtrl.text.trim() : null,
      region: _protocol == TvRemoteProtocol.s3 ? _regionCtrl.text.trim() : null,
      pinnedHostKeySha256: _protocol == TvRemoteProtocol.sftp ? _hostKey : null,
      credentialMode: _credentialMode,
      pinned: _existing?.pinned ?? false,
    );
  }

  /// Resolves the inline secret string to pass to Rust, or `null` when using
  /// `askEveryTime` or a private key already staged inside Rust RAM.
  String? _resolveInlineSecret() {
    if (_credentialMode == TvCredentialMode.askEveryTime) {
      return null;
    }
    if (_protocol == TvRemoteProtocol.sftp) {
      switch (_sftpAuth) {
        case _SftpAuthMethod.password:
          return _secretCtrl.text.isEmpty ? null : _secretCtrl.text;
        case _SftpAuthMethod.tvGeneratedKey:
          // Private key lives strictly in Rust RAM until sealed to Keystore.
          return null;
        case _SftpAuthMethod.importKey:
          if (_stagedUsbKeySummary != null) {
            // USB key file is already staged inside Rust RAM.
            return null;
          }
          final pem = _pemKeyCtrl.text.trim();
          if (pem.isEmpty) return null;
          final pass = _keyPassphraseCtrl.text;
          return pass.isEmpty ? pem : '$pem\u0000$pass';
      }
    }
    return _secretCtrl.text.isEmpty ? null : _secretCtrl.text;
  }

  Future<void> _generateTvSshKey() async {
    setState(() {
      _generatingKey = true;
      _error = null;
      _status = null;
    });
    try {
      final pubKey = await widget.sources.generateSshKey(_draftProfileId);
      if (!mounted) return;
      setState(() {
        _generatedPublicKey = pubKey;
        _stagedUsbKeySummary = null;
        _stagedUsbKeyFileName = null;
        _credentialMode = TvCredentialMode.savedKeystore;
        _status =
            'Generated ECDSA P-384 key on this TV. Add the public key below to '
            '~/.ssh/authorized_keys on your server, then Test connection.';
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = 'Could not generate SSH key: ${tvErrorText(e)}');
      _scrollToBottomBanner();
    } finally {
      if (mounted) setState(() => _generatingKey = false);
    }
  }

  Future<void> _pickUsbSshKey() async {
    setState(() {
      _loadingUsbKey = true;
      _error = null;
      _status = null;
    });
    try {
      final files = await widget.sources.listUsbKeyfiles();
      if (!mounted) return;
      setState(() => _loadingUsbKey = false);

      if (files.isEmpty) {
        setState(() {
          _error =
              'No key files found on attached USB drives. Plug in a USB drive '
              'containing your OpenSSH/PEM private key, or paste it below.';
        });
        return;
      }

      final chosen = await showDialog<TvUsbKeyfile>(
        context: context,
        builder: (_) => TvUsbFilePickerDialog(
          title: 'Select SSH Key File from USB',
          subtitle:
              'The key is read directly in Rust and sealed into Android Keystore.',
          files: files,
        ),
      );
      if (!mounted || chosen == null) return;

      setState(() => _loadingUsbKey = true);
      final pass = _keyPassphraseCtrl.text;
      final summary = await widget.sources.stageSshKeyFile(
        _draftProfileId,
        chosen.filePath,
        passphrase: pass.isEmpty ? null : pass,
      );
      if (!mounted) return;
      _pemKeyCtrl.clear();
      _keyPassphraseCtrl.clear();
      setState(() {
        _stagedUsbKeySummary = summary;
        _stagedUsbKeyFileName = chosen.fileName;
        _generatedPublicKey = null;
        _credentialMode = TvCredentialMode.savedKeystore;
        _status = 'Loaded SSH key "${chosen.fileName}" directly in Rust.';
        _error = null;
      });
    } catch (e) {
      if (!mounted) return;
      setState(
        () => _error = 'Could not load SSH key from USB: ${tvErrorText(e)}',
      );
      _scrollToBottomBanner();
    } finally {
      if (mounted) setState(() => _loadingUsbKey = false);
    }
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
    var secret = _resolveInlineSecret();
    if (_credentialMode == TvCredentialMode.askEveryTime &&
        (_protocol != TvRemoteProtocol.sftp || _hostKey != null)) {
      secret = await askTvServerSecret(
        context,
        draft,
        note: 'It is only used for this test, and not saved.',
        confirmLabel: 'Test connection',
      );
      if (!mounted) return;
      if (secret == null) return _focusAfterFrame(_testBtnFocus);
    }

    setState(() {
      _testing = true;
      _error = null;
      _status = null;
    });

    // It cancels the test now.
    _focusAfterFrame(_testBtnFocus);

    FocusNode nextFocus = _testBtnFocus;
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
            _pinnedAddress = _address;
            _status =
                'SFTP host key verified and pinned. Select Test connection '
                'again to verify login and vault layout.';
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
        _scrollToBottomBanner();
        return;
      }

      if (result.ok) {
        nextFocus = _saveBtnFocus;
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
      _scrollToBottomBanner();
    } catch (e) {
      if (!mounted) return;
      setState(() {
        if (e is FfiError && e.code == 'cancelled') {
          _status = 'Connection test cancelled.';
          _error = null;
        } else {
          _error = 'Connection test failed: ${tvErrorText(e)}';
          _status = null;
        }
      });
      _scrollToBottomBanner();
    } finally {
      if (mounted) {
        setState(() => _testing = false);
        _focusAfterFrame(nextFocus);
      }
    }
  }

  Future<void> _save() async {
    final err = _validateDraft();
    if (err != null) {
      setState(() {
        _error = err;
        _status = null;
      });
      _scrollToBottomBanner();
      return;
    }

    final secret = _resolveInlineSecret();
    if (_credentialMode == TvCredentialMode.savedKeystore &&
        secret == null &&
        !_hasStagedRustKey &&
        !_canKeepLogin) {
      final msg = switch ((_protocol, _sftpAuth)) {
        (TvRemoteProtocol.sftp, _SftpAuthMethod.tvGeneratedKey) =>
          'Generate a TV SSH key first, or choose Password / Ask every time.',
        (TvRemoteProtocol.sftp, _SftpAuthMethod.importKey) =>
          'Pick an SSH key file from USB or paste a PEM private key first.',
        _ => 'Enter the server secret to save, or choose "Ask every time".',
      };
      setState(() {
        _error = msg;
        _status = null;
      });
      _scrollToBottomBanner();
      return;
    }

    final profile = _buildProfile();

    setState(() {
      _saving = true;
      _error = null;
    });

    try {
      await widget.sources.saveProfile(profile, secret: secret);
      _clearSecrets(discardStaged: false);
      _saved = true;
      if (mounted) Navigator.of(context).pop();
    } catch (e) {
      if (mounted) {
        setState(() {
          _saving = false;
          _error = 'Could not save profile: ${tvErrorText(e)}';
        });
        _scrollToBottomBanner();
        _focusAfterFrame(_saveBtnFocus);
      }
    }
  }

  void _cancel() {
    _clearSecrets(discardStaged: true);
    Navigator.of(context).pop();
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final busy = _testing || _saving || _generatingKey || _loadingUsbKey;
    final tvKeyOnlySaved =
        _protocol == TvRemoteProtocol.sftp &&
        _sftpAuth == _SftpAuthMethod.tvGeneratedKey;

    return Focus(
      canRequestFocus: false,
      skipTraversal: true,
      onKeyEvent: (_, event) {
        if (event is KeyDownEvent && isTvBackKey(event.logicalKey)) {
          if (_testing) {
            widget.sources.cancelTest();
            return KeyEventResult.handled;
          }
          if (!busy) {
            _cancel();
            return KeyEventResult.handled;
          }
        }
        return KeyEventResult.ignored;
      },
      child: TvOverscanScaffold(
        body: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                TvActionButton(
                  label: 'Back',
                  icon: 'arrow-left',
                  compact: true,
                  onPressed: busy ? null : _cancel,
                ),
                const SizedBox(width: 16),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        _existing == null
                            ? 'Add Remote Vault'
                            : 'Edit Remote Vault',
                        style: TextStyle(
                          color: p.text,
                          fontSize: 26,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      Text(
                        'Use D-pad Up/Down to scroll. Press OK on any box to type.',
                        style: TextStyle(color: p.muted, fontSize: 14),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 16),
            Expanded(
              child: SingleChildScrollView(
                controller: _scrollCtrl,
                padding: const EdgeInsets.only(bottom: 24),
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 960),
                  child: Column(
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
                              autofocus:
                                  proto ==
                                  (_existing?.protocol ?? TvRemoteProtocol.sftp),
                              selected: _protocol == proto,
                              onPressed: busy
                                  ? null
                                  : () {
                                      setState(() {
                                        if (_protocol != proto) {
                                          _clearSecrets(discardStaged: true);
                                        }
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
                      TvTextField(
                        fieldKey: const Key('tv_remote_label_field'),
                        controller: _labelCtrl,
                        enabled: !busy,
                        textInputAction: TextInputAction.next,
                        labelText: 'Vault Name',
                        hintText: 'e.g. Storage VPS or Home NAS',
                      ),
                      const SizedBox(height: 12),
                      Row(
                        children: [
                          Expanded(
                            flex: 3,
                            child: TvTextField(
                              fieldKey: const Key('tv_remote_host_field'),
                              controller: _hostCtrl,
                              onChanged: (_) => setState(() {}),
                              enabled: !busy,
                              textInputAction: TextInputAction.next,
                              labelText: _protocol == TvRemoteProtocol.sftp
                                  ? 'SFTP Host'
                                  : 'HTTPS Endpoint URL',
                              hintText: _protocol == TvRemoteProtocol.sftp
                                  ? 'vps.example.com or 192.168.1.10'
                                  : 'https://nas.example.com/dav',
                            ),
                          ),
                          if (_protocol == TvRemoteProtocol.sftp) ...[
                            const SizedBox(width: 12),
                            Expanded(
                              child: TvTextField(
                                fieldKey: const Key('tv_remote_port_field'),
                                controller: _portCtrl,
                                onChanged: (_) => setState(() {}),
                                enabled: !busy,
                                keyboardType: TextInputType.number,
                                textInputAction: TextInputAction.next,
                                labelText: 'Port',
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
                              child: TvTextField(
                                fieldKey: const Key('tv_remote_bucket_field'),
                                controller: _bucketCtrl,
                                enabled: !busy,
                                textInputAction: TextInputAction.next,
                                labelText: 'Bucket',
                                hintText: 'my-pyxis-vault',
                              ),
                            ),
                            const SizedBox(width: 12),
                            Expanded(
                              child: TvTextField(
                                fieldKey: const Key('tv_remote_region_field'),
                                controller: _regionCtrl,
                                enabled: !busy,
                                textInputAction: TextInputAction.next,
                                labelText: 'Region',
                                hintText: 'us-east-1',
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 12),
                      ],
                      TvTextField(
                        fieldKey: const Key('tv_remote_path_field'),
                        controller: _pathCtrl,
                        enabled: !busy,
                        textInputAction: TextInputAction.next,
                        labelText: _protocol == TvRemoteProtocol.s3
                            ? 'Prefix (optional)'
                            : 'Remote Vault Path',
                        hintText: _protocol == TvRemoteProtocol.s3
                            ? 'vaults/family'
                            : '/srv/vault',
                      ),
                      const SizedBox(height: 12),
                      TvTextField(
                        fieldKey: const Key('tv_remote_username_field'),
                        controller: _usernameCtrl,
                        enabled: !busy,
                        textInputAction: TextInputAction.next,
                        labelText: _protocol == TvRemoteProtocol.s3
                            ? 'Access Key ID'
                            : 'Username',
                        hintText: _protocol == TvRemoteProtocol.sftp
                            ? 'e.g. pyxis-ro'
                            : null,
                      ),
                      if (_protocol == TvRemoteProtocol.sftp) ...[
                        const SizedBox(height: 16),
                        Text(
                          'SFTP Authentication',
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
                            for (final method in _SftpAuthMethod.values)
                              TvActionButton(
                                label: method.label,
                                compact: true,
                                selected: _sftpAuth == method,
                                onPressed: busy
                                    ? null
                                    : () {
                                        if (_sftpAuth == method) return;
                                        setState(() {
                                          _clearSecrets(discardStaged: true);
                                          _sftpAuth = method;
                                          if (method ==
                                              _SftpAuthMethod.tvGeneratedKey) {
                                            _credentialMode =
                                                TvCredentialMode.savedKeystore;
                                          }
                                          _error = null;
                                          _status = null;
                                        });
                                      },
                              ),
                          ],
                        ),
                      ],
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
                              onPressed:
                                  busy ||
                                      (tvKeyOnlySaved &&
                                          mode == TvCredentialMode.askEveryTime)
                                  ? null
                                  : () {
                                      setState(() {
                                        _credentialMode = mode;
                                        if (mode ==
                                            TvCredentialMode.askEveryTime) {
                                          _clearSecrets(discardStaged: true);
                                        }
                                      });
                                    },
                            ),
                        ],
                      ),
                      const SizedBox(height: 8),
                      Text(
                        tvKeyOnlySaved
                            ? 'A TV-generated SSH private key stays sealed inside '
                                  'Android Keystore on this TV. Your vault passphrase '
                                  'is still asked every time.'
                            : _credentialMode.description,
                        style: TextStyle(color: p.muted, fontSize: 13),
                      ),
                      const SizedBox(height: 12),
                      if (_credentialMode == TvCredentialMode.askEveryTime)
                        Container(
                          width: double.infinity,
                          padding: const EdgeInsets.all(14),
                          decoration: BoxDecoration(
                            color: p.panel2,
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(color: p.line),
                          ),
                          child: Text(
                            'No server secret will be saved on this TV. You will be '
                            'asked for it each time you unlock this vault.',
                            style: TextStyle(color: p.muted, fontSize: 13),
                          ),
                        )
                      else if (_protocol == TvRemoteProtocol.sftp &&
                          _sftpAuth == _SftpAuthMethod.tvGeneratedKey)
                        _buildTvGeneratedKeySection(p, busy)
                      else if (_protocol == TvRemoteProtocol.sftp &&
                          _sftpAuth == _SftpAuthMethod.importKey)
                        _buildImportSshKeySection(p, busy)
                      else
                        TvTextField(
                          fieldKey: const Key('tv_remote_secret_field'),
                          controller: _secretCtrl,
                          enabled: !busy,
                          obscureText: true,
                          enableSuggestions: false,
                          autocorrect: false,
                          labelText: _protocol.secretLabel,
                          hintText: _canKeepLogin
                              ? 'Leave empty to keep the saved login'
                              : 'Encrypted with Android Keystore',
                        ),
                      if (_hostKey != null) ...[
                        const SizedBox(height: 12),
                        Container(
                          width: double.infinity,
                          padding: const EdgeInsets.all(12),
                          decoration: BoxDecoration(
                            color: p.success.withValues(alpha: 0.12),
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(
                              color: p.success.withValues(alpha: 0.5),
                            ),
                          ),
                          child: Text(
                            'Pinned SFTP host key: $_hostKey',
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
                          padding: const EdgeInsets.all(12),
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
                          padding: const EdgeInsets.all(12),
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
            ),
            const SizedBox(height: 12),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.only(top: 12),
              decoration: BoxDecoration(
                border: Border(top: BorderSide(color: p.line)),
              ),
              child: Wrap(
                spacing: 12,
                runSpacing: 10,
                alignment: WrapAlignment.spaceBetween,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  TvActionButton(
                    focusNode: _testBtnFocus,
                    label: _testing ? 'Testing… (cancel)' : 'Test connection',
                    icon: 'shield-check',
                    onPressed: _testing
                        ? widget.sources.cancelTest
                        : busy
                        ? null
                        : () => unawaited(_testConnection()),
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
                        focusNode: _saveBtnFocus,
                        label: _saving ? 'Saving…' : 'Save Vault',
                        variant: TvActionVariant.primary,
                        onPressed: busy ? null : () => unawaited(_save()),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildTvGeneratedKeySection(PyxisPalette p, bool busy) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: p.panel,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: p.line),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  _generatedPublicKey == null
                      ? 'Generate an ECDSA P-384 SSH key directly on this TV. '
                            'The private key never leaves Rust / Android Keystore.'
                      : 'Add this public key to ~/.ssh/authorized_keys on your '
                            'server (for a read-only SFTP account):',
                  style: TextStyle(color: p.text, fontSize: 14),
                ),
              ),
              const SizedBox(width: 14),
              TvActionButton(
                label: _generatingKey
                    ? 'Generating…'
                    : (_generatedPublicKey == null
                          ? 'Generate P-384 Key'
                          : 'Regenerate Key'),
                icon: 'lock',
                compact: true,
                variant: _generatedPublicKey == null
                    ? TvActionVariant.primary
                    : TvActionVariant.secondary,
                onPressed: busy ? null : () => unawaited(_generateTvSshKey()),
              ),
            ],
          ),
          if (_generatedPublicKey != null) ...[
            const SizedBox(height: 12),
            Container(
              key: const Key('tv_generated_ssh_pubkey'),
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: p.bg,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: p.accent.withValues(alpha: 0.6)),
              ),
              child: Text(
                _generatedPublicKey!,
                style: TextStyle(
                  color: p.text,
                  fontFamily: 'monospace',
                  fontSize: 13,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildImportSshKeySection(PyxisPalette p, bool busy) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: p.panel,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: p.line),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  'Load an OpenSSH / PEM private key from a USB drive (stays '
                  'in Rust) or paste it below using the Google TV phone app.',
                  style: TextStyle(color: p.muted, fontSize: 13),
                ),
              ),
              const SizedBox(width: 12),
              TvActionButton(
                label: _loadingUsbKey ? 'Scanning…' : 'Pick Key from USB',
                icon: 'disc',
                compact: true,
                onPressed: busy ? null : () => unawaited(_pickUsbSshKey()),
              ),
            ],
          ),
          const SizedBox(height: 12),
          TvTextField(
            fieldKey: const Key('tv_remote_key_passphrase_field'),
            controller: _keyPassphraseCtrl,
            enabled: !busy,
            obscureText: true,
            enableSuggestions: false,
            autocorrect: false,
            labelText: 'Key Passphrase (optional)',
            hintText: 'Enter before picking a passphrase-protected USB key',
          ),
          if (_stagedUsbKeySummary != null) ...[
            const SizedBox(height: 12),
            Container(
              key: const Key('tv_staged_usb_ssh_key'),
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: p.success.withValues(alpha: 0.12),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: p.success.withValues(alpha: 0.5)),
              ),
              child: Text(
                'USB key ready (${_stagedUsbKeyFileName ?? 'file'}): '
                '$_stagedUsbKeySummary',
                style: TextStyle(
                  color: p.success,
                  fontFamily: 'monospace',
                  fontSize: 13,
                ),
              ),
            ),
          ] else ...[
            const SizedBox(height: 12),
            TvTextField(
              fieldKey: const Key('tv_remote_pem_key_field'),
              controller: _pemKeyCtrl,
              enabled: !busy,
              maxLines: 3,
              minLines: 2,
              monospace: true,
              enableSuggestions: false,
              autocorrect: false,
              labelText: 'Or Paste OpenSSH / PEM Private Key',
              hintText: '-----BEGIN OPENSSH PRIVATE KEY-----',
            ),
          ],
        ],
      ),
    );
  }
}

class TvUsbFilePickerDialog extends StatelessWidget {
  const TvUsbFilePickerDialog({
    super.key,
    required this.title,
    required this.subtitle,
    required this.files,
  });

  final String title;
  final String subtitle;
  final List<TvUsbKeyfile> files;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Dialog(
      backgroundColor: p.panel,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: p.line, width: 1.5),
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 640, maxHeight: 540),
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                title,
                style: TextStyle(
                  color: p.text,
                  fontSize: 22,
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 6),
              Text(
                subtitle,
                style: TextStyle(color: p.muted, fontSize: 13),
              ),
              const SizedBox(height: 16),
              Flexible(
                child: ListView.separated(
                  shrinkWrap: true,
                  itemCount: files.length,
                  separatorBuilder: (_, _) => const SizedBox(height: 10),
                  itemBuilder: (_, index) {
                    final f = files[index];
                    return TvFocusableCard(
                      autofocus: index == 0,
                      padding: const EdgeInsets.symmetric(
                        horizontal: 16,
                        vertical: 12,
                      ),
                      onActivate: () => Navigator.of(context).pop(f),
                      child: Row(
                        children: [
                          PyxisIcon('lock', size: 20, color: p.accent),
                          const SizedBox(width: 12),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  f.fileName,
                                  style: TextStyle(
                                    color: p.text,
                                    fontSize: 16,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                Text(
                                  '${f.volumeLabel} · ${f.sizeBytes} bytes',
                                  style: TextStyle(
                                    color: p.muted,
                                    fontSize: 12,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    );
                  },
                ),
              ),
              const SizedBox(height: 16),
              Align(
                alignment: Alignment.centerRight,
                child: TvActionButton(
                  label: 'Cancel',
                  onPressed: () => Navigator.of(context).pop(),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
