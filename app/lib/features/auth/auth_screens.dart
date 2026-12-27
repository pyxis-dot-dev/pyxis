import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/kdf_text.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/settings/recovery_dialogs.dart';
import 'package:pyxis/features/auth/pyxis_os_screens.dart';
import 'package:pyxis/features/container/remote_vault.dart';
import 'package:pyxis/features/container/synced_vault.dart';
import 'package:pyxis/platform/pyxis_os.dart';

/// Start screen: Desktop vault/folder picker + Remembered last vault, or
/// Android vault list + New/Open/Move vault controls.
class StartScreen extends StatefulWidget {
  const StartScreen({
    super.key,
    required this.controller,
    this.onOpenSettings,
  });

  final PyxisAppController controller;
  final VoidCallback? onOpenSettings;

  @override
  State<StartScreen> createState() => _StartScreenState();
}

class _StartScreenState extends State<StartScreen> {
  Future<void> _showCreateMobileVaultDialog() async {
    final chosen = await showDialog<({String name, String place})>(
      context: context,
      builder: (_) => _NewMobileVaultDialog(
        vaultsAnywhere: widget.controller.platformInfo.vaultsAnywhere,
      ),
    );
    if (chosen != null && chosen.name.isNotEmpty) {
      await widget.controller.mobileChooseVault(
        name: chosen.name,
        create: true,
        place: chosen.place,
      );
    }
  }

  Future<void> _moveVault(FfiVaultEntry vault) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text('Move "${vault.name}"?'),
        content: const Text(
          'Pyxis copies the vault to the folder you choose next, then deletes '
          'it here.\n\nIf a sync app keeps this folder, let it finish first, on '
          'your other devices too: what arrives after the move stays in the '
          'old folder.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Choose folder…'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      await widget.controller.moveMobileVault(vault.path ?? vault.name);
    }
  }

  Future<void> _openRemoteVault() async {
    if (await askForRemoteVault(context)) {
      await widget.controller.pickRemoteVault();
    }
  }

  Future<void> _forgetRemoteVault(FfiVaultEntry vault) async {
    final path = vault.path;
    if (path != null && await confirmForgetRemoteVault(context, vault.name)) {
      await widget.controller.forgetRemoteVault(path);
    }
  }

  Widget? _vaultAction(FfiVaultEntry vault) {
    final c = widget.controller;
    if (vault.remote) {
      return IconButton(
        icon: const PyxisIcon('x', size: 18),
        tooltip: 'Remove from the list…',
        onPressed: c.busy ? null : () => _forgetRemoteVault(vault),
      );
    }
    if (!c.platformInfo.vaultsAnywhere) return null;
    return IconButton(
      icon: const PyxisIcon('folder-input', size: 18),
      tooltip: 'Move vault…',
      onPressed: c.busy ? null : () => _moveVault(vault),
    );
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final c = widget.controller;
    final isAndroid = c.platformInfo.platform == 'android';
    final lastVault = c.settings.lastVault;

    return Scaffold(
      appBar: AppBar(
        actions: [
          if (widget.onOpenSettings != null)
            IconButton(
              icon: const PyxisIcon('settings', size: 20),
              tooltip: 'Settings & About',
              onPressed: widget.onOpenSettings,
            ),
        ],
      ),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 440),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const PyxisLogo(size: 72),
                const SizedBox(height: 14),
                const Text(
                  'Pyxis',
                  style: TextStyle(
                    fontSize: 32,
                    fontWeight: FontWeight.w700,
                    letterSpacing: -0.5,
                  ),
                ),
                const SizedBox(height: 6),
                Text(
                  'Encrypted local photo and video vault',
                  style: TextStyle(color: p.muted),
                  textAlign: TextAlign.center,
                ),
                const SizedBox(height: 16),
                const BootTrustNotice(bottomGap: 0),
                if (c.statusBanner != null) ...[
                  const SizedBox(height: 16),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: p.panel,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: p.line),
                    ),
                    child: Text(
                      c.statusBanner!,
                      style: TextStyle(color: p.text, fontSize: 13),
                      textAlign: TextAlign.center,
                    ),
                  ),
                ],
                if (c.error != null) ...[
                  const SizedBox(height: 16),
                  PyxisErrorBanner(error: c.error!, onDismiss: c.clearError),
                ],
                const SizedBox(height: 24),
                if (kPyxisOs)
                  PyxisOsSticksPanel(controller: c)
                else if (!isAndroid) ...[
                  if (lastVault != null) ...[
                    SizedBox(
                      width: double.infinity,
                      child: FilledButton.icon(
                        onPressed: c.busy ? null : c.openLastVault,
                        icon: PyxisIcon(
                          'lock',
                          size: 18,
                          color: p.onAccent,
                        ),
                        label: Text('Unlock ${lastVault.name}'),
                      ),
                    ),
                    const SizedBox(height: 6),
                    Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        Flexible(
                          child: Text(
                            lastVault.path,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 12,
                              color: p.muted,
                            ),
                          ),
                        ),
                        const SizedBox(width: 8),
                        TextButton(
                          onPressed: c.busy ? null : c.forgetLastVault,
                          child: const Text('Forget'),
                        ),
                      ],
                    ),
                    const SizedBox(height: 14),
                  ],
                  Row(
                    children: [
                      Expanded(
                        child: lastVault == null
                            ? FilledButton.icon(
                                onPressed: c.busy ? null : c.pickExistingVault,
                                icon: PyxisIcon(
                                  'folder',
                                  size: 18,
                                  color: p.onAccent,
                                ),
                                label: const Text('Open vault…'),
                              )
                            : OutlinedButton.icon(
                                onPressed: c.busy ? null : c.pickExistingVault,
                                icon: const PyxisIcon('folder', size: 18),
                                label: const Text('Open vault…'),
                              ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: OutlinedButton.icon(
                          onPressed: c.busy ? null : c.pickFolderForNewOrExisting,
                          icon: const PyxisIcon('folder-plus', size: 18),
                          label: const Text('New vault…'),
                        ),
                      ),
                    ],
                  ),
                ] else ...[
                  if (c.mobileVaults.isNotEmpty) ...[
                    Card(
                      child: Column(
                        children: [
                          for (final v in c.mobileVaults)
                            ListTile(
                              leading: const PyxisIcon('lock', size: 18),
                              title: Text(v.name),
                              subtitle: Text(
                                v.remote ? 'On a server, view only' : v.place,
                                style: TextStyle(
                                  color: p.muted,
                                  fontSize: 12,
                                ),
                              ),
                              trailing: _vaultAction(v),
                              onTap: c.busy
                                  ? null
                                  : () {
                                      if (v.path != null) {
                                        unawaited(c.openKnownVault(v.path!));
                                      } else {
                                        unawaited(
                                          c.mobileChooseVault(
                                            name: v.name,
                                            create: false,
                                          ),
                                        );
                                      }
                                    },
                            ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 14),
                  ],
                  SizedBox(
                    width: double.infinity,
                    child: FilledButton.icon(
                      onPressed: c.busy ? null : _showCreateMobileVaultDialog,
                      icon: PyxisIcon(
                        'plus',
                        size: 18,
                        color: p.onAccent,
                      ),
                      label: const Text('New vault'),
                    ),
                  ),
                  if (c.platformInfo.vaultsAnywhere) ...[
                    const SizedBox(height: 10),
                    SizedBox(
                      width: double.infinity,
                      child: OutlinedButton.icon(
                        onPressed: c.busy ? null : c.pickExistingVault,
                        icon: const PyxisIcon('folder', size: 18),
                        label: const Text('Open vault from folder…'),
                      ),
                    ),
                  ],
                  const SizedBox(height: 10),
                  SizedBox(
                    width: double.infinity,
                    child: OutlinedButton.icon(
                      key: const Key('open-remote-vault'),
                      onPressed: c.busy ? null : _openRemoteVault,
                      icon: const PyxisIcon('folder-input', size: 18),
                      label: const Text('Open vault on a server…'),
                    ),
                  ),
                  if (c.progress != null) ...[
                    const SizedBox(height: 14),
                    RemoteWait(app: c),
                  ],
                ],
                const SizedBox(height: 28),
                Text(
                  'v${c.appInfo.version} (${c.appInfo.git}) · Offline encrypted storage',
                  style: TextStyle(color: p.muted, fontSize: 12),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// Asks for the name and place of a new vault on Android.
///
/// It owns its text controller: the create screen replaces the start screen
/// while this dialog still fades out, so the start screen can't.
class _NewMobileVaultDialog extends StatefulWidget {
  const _NewMobileVaultDialog({required this.vaultsAnywhere});

  final bool vaultsAnywhere;

  @override
  State<_NewMobileVaultDialog> createState() => _NewMobileVaultDialogState();
}

class _NewMobileVaultDialogState extends State<_NewMobileVaultDialog> {
  final TextEditingController _nameCtrl = TextEditingController();
  late String _place = widget.vaultsAnywhere ? 'default' : 'app';

  @override
  void dispose() {
    _nameCtrl.dispose();
    super.dispose();
  }

  void _submit() =>
      Navigator.of(context).pop((name: _nameCtrl.text.trim(), place: _place));

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('New vault'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          TextField(
            controller: _nameCtrl,
            autofocus: true,
            decoration: const InputDecoration(
              labelText: 'Vault name',
              hintText: 'Photos',
            ),
            onSubmitted: (_) => _submit(),
          ),
          if (widget.vaultsAnywhere) ...[
            const SizedBox(height: 14),
            DropdownButtonFormField<String>(
              initialValue: _place,
              isExpanded: true,
              decoration: const InputDecoration(
                labelText: 'Where to keep it',
              ),
              items: const [
                DropdownMenuItem(
                  value: 'default',
                  child: Text(
                    'Documents/Pyxis (default)',
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                DropdownMenuItem(
                  value: 'pick',
                  child: Text(
                    'Choose folder…',
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                DropdownMenuItem(
                  value: 'app',
                  child: Text(
                    'Inside Pyxis (app storage)',
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ],
              onChanged: (v) {
                if (v != null) setState(() => _place = v);
              },
            ),
          ],
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: _submit,
          child: const Text('Continue'),
        ),
      ],
    );
  }
}

/// Unlock screen: passphrase entry + Android QuickUnlock biometric option +
/// recovery trigger.
class UnlockScreen extends StatefulWidget {
  const UnlockScreen({
    super.key,
    required this.controller,
    this.onOpenRecover,
  });

  final PyxisAppController controller;
  final VoidCallback? onOpenRecover;

  @override
  State<UnlockScreen> createState() => _UnlockScreenState();
}

class _UnlockScreenState extends State<UnlockScreen> {
  final TextEditingController _passwordCtrl = TextEditingController();
  final FocusNode _passwordFocus = FocusNode(debugLabel: 'password');
  bool _obscure = true;
  bool _autoPrompted = false;

  @override
  void initState() {
    super.initState();
    widget.controller.addListener(_maybeAutoPrompt);
    WidgetsBinding.instance.addPostFrameCallback((_) => _maybeAutoPrompt());
  }

  void _maybeAutoPrompt() {
    if (_autoPrompted || !mounted) return;
    final qs = widget.controller.quickStatus;
    if (qs != null && qs.enabled && qs.allowed && qs.autoPrompt && !widget.controller.busy) {
      _autoPrompted = true;
      unawaited(widget.controller.unlockWithBiometrics());
    }
  }

  @override
  void dispose() {
    widget.controller.removeListener(_maybeAutoPrompt);
    _passwordCtrl.clear();
    _passwordCtrl.dispose();
    _passwordFocus.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final password = _passwordCtrl.text;
    if (password.isEmpty || widget.controller.busy) return;
    final ok = await widget.controller.unlockWithPassword(password);
    if (!mounted) return;
    final error = widget.controller.error;
    // No error: it was cancelled, perhaps because the user left the app. The
    // next one to look at it must not find the password there.
    if (ok || error == null || error.code == 'wrong-password') {
      _passwordCtrl.clear();
    }
    if (!ok) _refocusPassword();
  }

  /// The field is disabled while the password is checked, which drops its
  /// focus; give it back so a keyboard-only user can simply try again.
  void _refocusPassword() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && _passwordFocus.canRequestFocus) {
        _passwordFocus.requestFocus();
      }
    });
    WidgetsBinding.instance.scheduleFrame();
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final c = widget.controller;
    final folder = c.pendingFolder;
    final isRemote = folder?.remote ?? false;
    final qs = c.quickStatus;

    return Scaffold(
      appBar: AppBar(
        leading: IconButton(
          icon: const PyxisIcon('arrow-left', size: 20),
          tooltip: 'Back',
          onPressed: c.busy ? null : c.backToStart,
        ),
        title: const Text('Unlock vault'),
      ),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 400),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const Center(child: PyxisLogo(size: 52)),
                const SizedBox(height: 16),
                const BootTrustNotice(),
                if (kPyxisOs && c.osVault != null)
                  PhraseNotice(result: c.osPhrase),
                if (folder != null) ...[
                  Text(
                    folder.path,
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 13,
                      color: p.muted,
                    ),
                  ),
                  const SizedBox(height: 16),
                ],
                if (qs != null && qs.turnedOff != null) ...[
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
                      qs.turnedOff!,
                      style: TextStyle(color: p.warning, fontSize: 13),
                    ),
                  ),
                  const SizedBox(height: 12),
                ],
                if (qs != null && qs.enabled) ...[
                  if (qs.allowed) ...[
                    FilledButton.icon(
                      onPressed: c.busy ? null : c.unlockWithBiometrics,
                      icon: PyxisIcon(
                        'fingerprint',
                        size: 20,
                        color: p.onAccent,
                      ),
                      label: const Text('Quick unlock with biometrics'),
                    ),
                    const SizedBox(height: 8),
                  ],
                  if (qs.message.isNotEmpty) ...[
                    Text(
                      qs.message,
                      textAlign: TextAlign.center,
                      style: TextStyle(color: p.muted, fontSize: 13),
                    ),
                    const SizedBox(height: 14),
                  ],
                ],
                TextField(
                  controller: _passwordCtrl,
                  focusNode: _passwordFocus,
                  autofocus: qs == null || !qs.allowed,
                  obscureText: _obscure,
                  enabled: !c.busy,
                  decoration: InputDecoration(
                    labelText: 'Password',
                    suffixIcon: IconButton(
                      icon: PyxisIcon(_obscure ? 'eye' : 'eye-off', size: 18),
                      tooltip: _obscure ? 'Show password' : 'Hide password',
                      onPressed: () => setState(() => _obscure = !_obscure),
                    ),
                  ),
                  onSubmitted: (_) => _submit(),
                ),
                if (folder?.requiresKeyfile == true) ...[
                  const SizedBox(height: 12),
                  ListenableBuilder(
                    listenable: c,
                    builder: (_, _) => Container(
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: p.panel,
                        border: Border.all(
                          color: c.pendingKeyfileName != null
                              ? p.accent.withValues(alpha: 0.6)
                              : p.warning.withValues(alpha: 0.55),
                        ),
                        borderRadius: BorderRadius.circular(8),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              PyxisIcon(
                                'shield-check',
                                size: 16,
                                color: c.pendingKeyfileName != null
                                    ? p.accent
                                    : p.warning,
                              ),
                              const SizedBox(width: 6),
                              const Text(
                                'Keyfile required (2FA)',
                                style: TextStyle(
                                  fontWeight: FontWeight.w600,
                                  fontSize: 13,
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 6),
                          Text(
                            'This vault requires both your password and its keyfile.',
                            style: TextStyle(color: p.muted, fontSize: 12),
                          ),
                          const SizedBox(height: 8),
                          Wrap(
                            spacing: 8,
                            runSpacing: 6,
                            crossAxisAlignment: WrapCrossAlignment.center,
                            children: [
                              OutlinedButton(
                                onPressed: c.busy
                                    ? null
                                    : () => unawaited(c.pickKeyfile()),
                                child: const Text('Choose keyfile…'),
                              ),
                              if (c.pendingKeyfileName != null)
                                InputChip(
                                  label: Text(c.pendingKeyfileName!),
                                  onDeleted: c.busy
                                      ? null
                                      : () => unawaited(c.clearPendingKeyfile()),
                                ),
                            ],
                          ),
                        ],
                      ),
                    ),
                  ),
                ],
                const SizedBox(height: 14),
                FilledButton(
                  onPressed: c.busy ? null : _submit,
                  child: c.busy
                      ? SizedBox(
                          height: 18,
                          width: 18,
                          child: CircularProgressIndicator(
                            strokeWidth: 2,
                            color: p.onAccent,
                          ),
                        )
                      : const Text('Unlock'),
                ),
                if (c.error != null) ...[
                  const SizedBox(height: 14),
                  PyxisErrorBanner(error: c.error!, onDismiss: c.clearError),
                ],
                if (isRemote && c.busy) ...[
                  const SizedBox(height: 14),
                  RemoteWait(app: c),
                ],
                if (folder?.hasRecoveryKey == true && !isRemote) ...[
                  const SizedBox(height: 14),
                  OutlinedButton.icon(
                    onPressed: c.busy
                        ? null
                        : () => unawaited(
                            showRecoveryKeyUnlockDialog(context, app: c),
                          ),
                    icon: const PyxisIcon('shield-check', size: 16),
                    label: const Text('Unlock with Recovery Key…'),
                  ),
                ],
                if (!isPyxisOs &&
                    !isRemote &&
                    widget.onOpenRecover != null) ...[
                  const SizedBox(height: 18),
                  TextButton(
                    onPressed: c.busy ? null : widget.onOpenRecover,
                    child: const Text('Check or recover damaged vault…'),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// Reusable Argon2 KDF strength selector with real parameters, timing estimate,
/// and memory warnings (shared by Create Vault and Change Password).
class KdfStrengthPicker extends StatelessWidget {
  const KdfStrengthPicker({
    super.key,
    required this.choices,
    required this.selectedId,
    required this.onChanged,
    this.estimatesMs,
    this.enabled = true,
  });

  final FfiStrengthChoices choices;
  final String selectedId;
  final ValueChanged<String> onChanged;
  final Map<String, int>? estimatesMs;
  final bool enabled;

  @override
  Widget build(BuildContext context) {
    final pal = PyxisPalette.of(context);
    final selected = choices.presets.firstWhere(
      (p) => p.id == selectedId,
      orElse: () => choices.presets.first,
    );
    final warnings = presetWarnings(selected);
    final estimate = estimatesMs?[selected.id];

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        DropdownButtonFormField<String>(
          initialValue: selected.id,
          isExpanded: true,
          decoration: const InputDecoration(labelText: 'Unlock strength (Argon2id)'),
          items: [
            for (final p in choices.presets)
              DropdownMenuItem(
                value: p.id,
                child: Text(
                  presetLabel(p, choices.defaultPreset),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
          ],
          onChanged: enabled
              ? (value) {
                  if (value != null) onChanged(value);
                }
              : null,
        ),
        const SizedBox(height: 6),
        Text(
          presetNumbers(selected),
          style: TextStyle(
            fontFamily: 'monospace',
            fontSize: 12,
            color: pal.muted,
          ),
        ),
        const SizedBox(height: 4),
        Text(
          kPresetHelp[selected.id] ?? '',
          style: TextStyle(color: pal.muted, fontSize: 13),
        ),
        const SizedBox(height: 4),
        Text(
          estimateText(estimate),
          style: TextStyle(color: pal.muted, fontSize: 12),
        ),
        for (final w in warnings) ...[
          const SizedBox(height: 6),
          Text(
            w,
            style: TextStyle(color: pal.warning, fontSize: 13),
          ),
        ],
      ],
    );
  }
}

/// Create new vault screen: passphrase + confirmation, cipher choice, Argon2
/// strength picker with live benchmarks, and initial container size.
class CreateVaultScreen extends StatefulWidget {
  const CreateVaultScreen({super.key, required this.controller});

  final PyxisAppController controller;

  @override
  State<CreateVaultScreen> createState() => _CreateVaultScreenState();
}

class _CreateVaultScreenState extends State<CreateVaultScreen> {
  final TextEditingController _passwordCtrl = TextEditingController();
  final TextEditingController _confirmCtrl = TextEditingController();
  bool _obscure = true;
  String _algorithm = 'xchacha20poly1305';
  late String _strength;
  bool _synced = false;
  bool _hideUsed = true;
  bool _large = false;
  String? _localError;

  @override
  void initState() {
    super.initState();
    _strength = widget.controller.strengthChoices.defaultPreset;
  }

  @override
  void dispose() {
    _passwordCtrl.clear();
    _confirmCtrl.clear();
    _passwordCtrl.dispose();
    _confirmCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final minChars = widget.controller.appInfo.minPasswordChars.toInt();
    final pass = _passwordCtrl.text;
    if (pass.runes.length < minChars) {
      setState(
        () => _localError = 'Use at least $minChars characters for the vault password.',
      );
      return;
    }
    if (pass != _confirmCtrl.text) {
      setState(() => _localError = 'The two passwords do not match.');
      return;
    }
    setState(() => _localError = null);
    final ok = await widget.controller.createVault(
      password: pass,
      algorithm: _algorithm,
      strength: _strength,
      synced: _synced,
      hideUsed: _hideUsed,
      large: _large,
    );
    if (ok && mounted) {
      _passwordCtrl.clear();
      _confirmCtrl.clear();
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final c = widget.controller;
    final folder = c.pendingFolder;
    final minChars = c.appInfo.minPasswordChars.toInt();

    return Scaffold(
      appBar: AppBar(
        leading: IconButton(
          icon: const PyxisIcon('arrow-left', size: 20),
          tooltip: 'Back',
          onPressed: c.busy ? null : c.backToStart,
        ),
        title: const Text('Create new vault'),
      ),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 440),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const BootTrustNotice(),
                if (folder != null) ...[
                  Text(
                    folder.path,
                    style: TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 13,
                      color: p.muted,
                    ),
                  ),
                  const SizedBox(height: 16),
                ],
                TextField(
                  controller: _passwordCtrl,
                  autofocus: true,
                  obscureText: _obscure,
                  enabled: !c.busy,
                  decoration: InputDecoration(
                    labelText: 'New password (min $minChars characters)',
                    suffixIcon: IconButton(
                      icon: PyxisIcon(_obscure ? 'eye' : 'eye-off', size: 18),
                      tooltip: _obscure ? 'Show password' : 'Hide password',
                      onPressed: () => setState(() => _obscure = !_obscure),
                    ),
                  ),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _confirmCtrl,
                  obscureText: _obscure,
                  enabled: !c.busy,
                  decoration: const InputDecoration(labelText: 'Confirm password'),
                  onSubmitted: (_) => _submit(),
                ),
                const SizedBox(height: 16),
                DropdownButtonFormField<String>(
                  initialValue: _algorithm,
                  isExpanded: true,
                  decoration: const InputDecoration(labelText: 'Encryption cipher'),
                  items: const [
                    DropdownMenuItem(
                      value: 'xchacha20poly1305',
                      child: Text(
                        'XChaCha20-Poly1305 (default)',
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                    DropdownMenuItem(
                      value: 'aes256gcm',
                      child: Text(
                        'AES-256-GCM',
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                  ],
                  onChanged: c.busy
                      ? null
                      : (v) {
                          if (v != null) setState(() => _algorithm = v);
                        },
                ),
                const SizedBox(height: 16),
                KdfStrengthPicker(
                  choices: c.strengthChoices,
                  selectedId: _strength,
                  estimatesMs: c.kdfEstimatesMs,
                  enabled: !c.busy,
                  onChanged: (v) => setState(() => _strength = v),
                ),
                // pyxisOS can't open these vaults yet.
                if (!isPyxisOs) ...[
                  const SizedBox(height: 8),
                  CheckboxListTile(
                    key: const Key('create-synced'),
                    contentPadding: EdgeInsets.zero,
                    controlAffinity: ListTileControlAffinity.leading,
                    value: _synced,
                    onChanged: c.busy
                        ? null
                        : (v) => setState(() => _synced = v ?? false),
                    title: const Text('For a synced folder'),
                    subtitle: const Text(
                      kSyncedVaultHelp,
                      style: TextStyle(fontSize: 12),
                    ),
                  ),
                  if (_synced) ...[
                    HideUsedTile(
                      value: _hideUsed,
                      onChanged: c.busy
                          ? null
                          : (v) => setState(() => _hideUsed = v),
                    ),
                    LargeVaultTile(
                      value: _large,
                      onChanged: c.busy
                          ? null
                          : (v) => setState(() => _large = v),
                    ),
                  ],
                ],
                const SizedBox(height: 16),
                ListenableBuilder(
                  listenable: c,
                  builder: (_, _) => Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: p.panel,
                      border: Border.all(
                        color: c.pendingKeyfileName != null
                            ? p.accent.withValues(alpha: 0.6)
                            : p.line,
                      ),
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            PyxisIcon(
                              'shield-check',
                              size: 16,
                              color: c.pendingKeyfileName != null
                                  ? p.accent
                                  : p.muted,
                            ),
                            const SizedBox(width: 6),
                            const Text(
                              'Optional Keyfile 2FA',
                              style: TextStyle(
                                fontWeight: FontWeight.w600,
                                fontSize: 13.5,
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 6),
                        Text(
                          'Require a separate file (for example on a USB stick) in addition to your password. Back up your keyfile safely — losing it without a recovery key means permanent loss of access.',
                          style: TextStyle(color: p.muted, fontSize: 12),
                        ),
                        const SizedBox(height: 10),
                        Wrap(
                          spacing: 8,
                          runSpacing: 6,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            OutlinedButton(
                              onPressed: c.busy
                                  ? null
                                  : () => unawaited(c.pickKeyfile()),
                              child: const Text('Pick keyfile…'),
                            ),
                            OutlinedButton(
                              onPressed: c.busy
                                  ? null
                                  : () => unawaited(c.generateKeyfile()),
                              child: const Text('Generate keyfile…'),
                            ),
                            if (c.pendingKeyfileName != null)
                              InputChip(
                                label: Text(c.pendingKeyfileName!),
                                onDeleted: c.busy
                                    ? null
                                    : () => unawaited(c.clearPendingKeyfile()),
                              ),
                          ],
                        ),
                      ],
                    ),
                  ),
                ),
                if (_localError != null) ...[
                  const SizedBox(height: 12),
                  Text(
                    _localError!,
                    style: TextStyle(color: p.danger),
                  ),
                ],
                if (c.error != null) ...[
                  const SizedBox(height: 12),
                  PyxisErrorBanner(error: c.error!, onDismiss: c.clearError),
                ],
                const SizedBox(height: 18),
                FilledButton(
                  onPressed: c.busy ? null : _submit,
                  child: c.busy
                      ? SizedBox(
                          height: 18,
                          width: 18,
                          child: CircularProgressIndicator(
                            strokeWidth: 2,
                            color: p.onAccent,
                          ),
                        )
                      : const Text('Create vault'),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
