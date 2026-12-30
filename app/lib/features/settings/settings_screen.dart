import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/kdf_text.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/auth_screens.dart';
import 'package:pyxis/features/auth/pyxis_os_screens.dart';
import 'package:pyxis/features/auth/vault_dialogs.dart';
import 'package:pyxis/features/settings/appearance_screen.dart';
import 'package:pyxis/features/settings/recovery_dialogs.dart';
import 'package:pyxis/features/settings/vault_list_settings.dart';
import 'package:pyxis/platform/pyxis_os.dart';

String _appearanceSummary(PyxisAppController app) {
  final surface = switch (app.themeMode) {
    PyxisThemeMode.dark => app.darkSurface.label,
    PyxisThemeMode.light => app.lightSurface.label,
    PyxisThemeMode.system =>
      '${app.darkSurface.label} / ${app.lightSurface.label}',
  };
  final accent = app.customAccentHex ?? app.accentPreset.label;
  return '${app.themeMode.label} · $surface · $accent';
}

/// Settings, Password Change, Master-Key Rekey, Android Biometric QuickUnlock,
/// and About screen.
class SettingsScreen extends StatefulWidget {
  const SettingsScreen({
    super.key,
    required this.app,
    this.onOpenDiagnostics,
  });

  final PyxisAppController app;
  final VoidCallback? onOpenDiagnostics;

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  late int _autoLockMinutes;
  late bool _lockWhenHidden;
  late bool _playbackKeepsUnlocked;
  late bool _rememberLastVault;
  late bool _wipeAfterImport;
  late bool _deleteAfterImport;
  late bool _deleteForGood;
  late String _containerGrow;

  FfiVaultSize? _vaultSize;
  FfiVaultDetails? _vaultDetails;
  String? _message;
  PyxisUiError? _error;
  bool _busy = false;

  // Password change & rekey form controllers
  final TextEditingController _curPassCtrl = TextEditingController();
  final TextEditingController _newPassCtrl = TextEditingController();
  final TextEditingController _confirmPassCtrl = TextEditingController();
  late String _strength;
  bool _alsoRekey = false;

  // Quick unlock controls (Android)
  final TextEditingController _quickPassCtrl = TextEditingController();
  String _quickPreset = 'balanced';
  bool _quickAutoPrompt = true;

  @override
  void initState() {
    super.initState();
    _syncFromSettings();
    _strength = widget.app.strengthChoices.defaultPreset;
    if (widget.app.screen == AppScreen.vault) {
      unawaited(_loadVaultSize());
      unawaited(_loadVaultDetails());
      unawaited(widget.app.runKdfBenchmark());
      if (widget.app.platformInfo.quickUnlock) {
        unawaited(widget.app.refreshQuickStatus());
      }
    }
  }

  void _syncFromSettings() {
    final s = widget.app.settings;
    _autoLockMinutes = s.autoLockMinutes;
    _lockWhenHidden = s.lockWhenHidden;
    _playbackKeepsUnlocked = s.playbackKeepsUnlocked;
    _rememberLastVault = s.rememberLastVault;
    _wipeAfterImport = s.wipeAfterImport;
    _deleteAfterImport = s.deleteAfterImport;
    _deleteForGood = s.deleteForGood;
    _containerGrow = s.containerGrow;
  }

  Future<void> _loadVaultSize() async {
    try {
      final sz = await widget.app.backend.vaultSize();
      if (mounted) setState(() => _vaultSize = sz);
    } catch (_) {}
  }

  Future<void> _loadVaultDetails() async {
    try {
      final details = await widget.app.backend.vaultDetails();
      if (mounted) setState(() => _vaultDetails = details);
    } catch (_) {}
  }

  Future<String?> _promptPassword({
    required String title,
    required String message,
    required String confirmLabel,
  }) async {
    final pass = await showDialog<String>(
      context: context,
      builder: (_) => _PasswordPromptDialog(
        title: title,
        message: message,
        confirmLabel: confirmLabel,
      ),
    );
    if (pass == null || pass.isEmpty) return null;
    return pass;
  }

  Future<void> _generateRecoveryKey() async {
    final hadExisting = _vaultDetails?.hasRecoveryKey ?? false;
    final pass = await _promptPassword(
      title: hadExisting ? 'Rotate recovery key' : 'Generate recovery key',
      message: hadExisting
          ? 'This creates a brand-new 256-bit recovery key and replaces the existing recovery slot in the current vault header. If you also want to invalidate old backup headers, $_newMasterKey afterward.'
          : 'This creates a one-time 256-bit recovery key that can unlock this vault if you forget your password or lose your keyfile. Keep it physically secure and separate from your vault.',
      confirmLabel: hadExisting ? 'Rotate key' : 'Generate key',
    );
    if (pass == null || !mounted) return;
    setState(() {
      _busy = true;
      _error = null;
      _message = null;
    });
    try {
      final key = await widget.app.backend.generateRecoveryKey(
        currentPassword: pass,
      );
      await _loadVaultDetails();
      if (!mounted) return;
      setState(() => _busy = false);
      await showRecoveryKeyRevealDialog(
        context,
        app: widget.app,
        recoveryKey: key,
      );
      if (mounted) {
        setState(
          () => _message = hadExisting
              ? 'Recovery key rotated.'
              : 'Recovery key enabled for this vault.',
        );
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = PyxisUiError.from(e);
          _busy = false;
        });
      }
    }
  }

  Future<void> _removeRecoveryKey() async {
    final pass = await _promptPassword(
      title: 'Remove recovery key',
      message:
          'This removes the recovery key slot from the current vault header. Note: removing the slot does not invalidate older backup copies of vault.pxh — $_newMasterKey if your recovery key may have been exposed.',
      confirmLabel: 'Remove recovery key',
    );
    if (pass == null || !mounted) return;
    setState(() {
      _busy = true;
      _error = null;
      _message = null;
    });
    try {
      await widget.app.backend.removeRecoveryKey(currentPassword: pass);
      await _loadVaultDetails();
      if (mounted) {
        setState(
          () => _message =
              'Recovery key removed from this vault header. If you need to revoke older backup headers, $_newMasterKey.',
        );
      }
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _attachPendingKeyfile() async {
    final fileName = widget.app.pendingKeyfileName;
    if (fileName == null) return;
    final hadExisting = _vaultDetails?.requiresKeyfile ?? false;
    final pass = await _promptPassword(
      title: hadExisting ? 'Replace keyfile (2FA)' : 'Enable keyfile 2FA',
      message:
          'Require "$fileName" together with your password to unlock this vault. Make sure you keep a safe backup of this keyfile.',
      confirmLabel: hadExisting ? 'Replace keyfile' : 'Enable keyfile 2FA',
    );
    if (pass == null || !mounted) return;
    setState(() {
      _busy = true;
      _error = null;
      _message = null;
    });
    try {
      await widget.app.backend.setKeyfile(
        currentPassword: pass,
        attachPending: true,
      );
      await widget.app.clearPendingKeyfile();
      await _loadVaultDetails();
      if (mounted) {
        setState(
          () => _message =
              'Keyfile 2FA updated. Both your password and "$fileName" are now required to unlock this vault.',
        );
      }
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _removeKeyfile() async {
    final pass = await _promptPassword(
      title: 'Remove keyfile 2FA',
      message:
          'Switch this vault back to password-only unlock? You will no longer need the keyfile to open it.',
      confirmLabel: 'Remove keyfile',
    );
    if (pass == null || !mounted) return;
    setState(() {
      _busy = true;
      _error = null;
      _message = null;
    });
    try {
      await widget.app.backend.setKeyfile(
        currentPassword: pass,
        attachPending: false,
      );
      await _loadVaultDetails();
      if (mounted) {
        setState(
          () => _message = 'Keyfile 2FA removed. Vault now unlocks with password only.',
        );
      }
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _persistSettings() async {
    await widget.app.saveSettings(
      FfiSettingsInput(
        autoLockMinutes: _autoLockMinutes,
        lockWhenHidden: _lockWhenHidden,
        playbackKeepsUnlocked: _playbackKeepsUnlocked,
        rememberLastVault: _rememberLastVault,
        wipeAfterImport: _wipeAfterImport,
        containerGrow: _containerGrow,
        deleteAfterImport: _deleteAfterImport,
        deleteForGood: _deleteForGood,
      ),
    );
    if (mounted) {
      setState(() {
        _syncFromSettings();
        _message = 'Settings saved.';
      });
    }
  }

  Future<void> _setRememberVaults(bool on) async {
    if (!on &&
        widget.app.vaultList.vaults.isNotEmpty &&
        !await confirmForgetAllVaults(context)) {
      return;
    }
    _rememberLastVault = on;
    await _persistSettings();
  }

  Future<void> _submitChangePassword() async {
    final cur = _curPassCtrl.text;
    final next = _newPassCtrl.text;
    final minChars = widget.app.appInfo.minPasswordChars.toInt();
    if (cur.isEmpty || next.runes.length < minChars) {
      setState(
        () => _error = PyxisUiError(
          code: 'invalid-input',
          message: 'Enter your current password and a new password of at least $minChars characters.',
        ),
      );
      return;
    }
    if (next != _confirmPassCtrl.text) {
      setState(
        () => _error = PyxisUiError(
          code: 'invalid-input',
          message: 'The two new passwords do not match.',
        ),
      );
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
      _message = null;
    });
    final release = widget.app.autoLock.beginHold();
    try {
      await widget.app.backend.changePassword(
        currentPassword: cur,
        newPassword: next,
        strength: _strength,
      );
      if (_alsoRekey) {
        try {
          final res = await widget.app.backend.rekeyVault(next);
          await _loadVaultDetails();
          if (mounted) {
            setState(
              () => _message = describeRekey(res, afterPasswordChange: true),
            );
          }
        } catch (rekeyErr) {
          if (mounted) {
            setState(
              () => _message = passwordChangedRekeyFailed(
                PyxisUiError.from(rekeyErr).message,
              ),
            );
          }
        }
      } else if (mounted) {
        setState(
          () => _message = passwordChanged(_newMasterKey).join('\n\n'),
        );
      }
      _curPassCtrl.clear();
      _newPassCtrl.clear();
      _confirmPassCtrl.clear();
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      release();
      if (mounted) setState(() => _busy = false);
    }
  }

  /// A vault for a synced folder gets a new master key as a copy.
  bool get _canRekey => widget.app.vaultInfo?.features.rekey ?? true;

  /// What makes old copies of the vault header useless.
  String get _newMasterKey => _canRekey
      ? 'run Rekey'
      : 'copy the vault into a new one with a new master key (Vault Info & '
            'Maintenance) and delete the old one';

  Future<void> _runStandaloneRekey() async {
    final ctrl = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Replace vault master key (Rekey)'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(rekeySizeHint(_vaultSize).text),
            const SizedBox(height: 12),
            TextField(
              enableIMEPersonalizedLearning: false,
              enableSuggestions: false,
              autocorrect: false,
              controller: ctrl,
              obscureText: true,
              autofocus: true,
              decoration: const InputDecoration(labelText: 'Vault password'),
              onSubmitted: (_) => Navigator.of(ctx).pop(true),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Start rekey'),
          ),
        ],
      ),
    );
    final pass = ctrl.text;
    ctrl.clear();
    ctrl.dispose();
    if (ok != true || pass.isEmpty) return;

    setState(() {
      _busy = true;
      _error = null;
      _message = null;
    });
    final release = widget.app.autoLock.beginHold();
    try {
      final res = await widget.app.backend.rekeyVault(pass);
      await widget.app.refreshVault();
      await _loadVaultDetails();
      if (mounted) setState(() => _message = describeRekey(res));
    } catch (e) {
      // It may have stopped because a sync app replaced the vault's file.
      await widget.app.refreshVault();
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      release();
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _enableQuickUnlock() async {
    final pass = _quickPassCtrl.text;
    if (pass.isEmpty) {
      setState(
        () => _error = PyxisUiError(
          code: 'invalid-input',
          message: 'Enter your vault password to turn on quick unlock.',
        ),
      );
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.app.backend.quickEnable(
        password: pass,
        preset: _quickPreset,
        autoPrompt: _quickAutoPrompt,
      );
      _quickPassCtrl.clear();
      await widget.app.refreshQuickStatus();
      if (mounted) setState(() => _message = 'Quick unlock turned on.');
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _disableQuickUnlock() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.app.backend.quickDisable();
      await widget.app.refreshQuickStatus();
      if (mounted) setState(() => _message = 'Quick unlock turned off.');
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  void dispose() {
    _curPassCtrl.clear();
    _newPassCtrl.clear();
    _confirmPassCtrl.clear();
    _quickPassCtrl.clear();
    _curPassCtrl.dispose();
    _newPassCtrl.dispose();
    _confirmPassCtrl.dispose();
    _quickPassCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final app = widget.app;
    final platform = app.platformInfo;
    final unlocked = app.screen == AppScreen.vault;
    final readOnly = app.vaultInfo?.readOnly ?? false;
    final isRemote = app.vaultInfo?.remote ?? false;
    final qs = app.quickStatus;
    final sizeHint = rekeySizeHint(_vaultSize);
    final canRekey = _canRekey;

    return Scaffold(
      appBar: AppBar(
        title: const Text('Settings & Security'),
      ),
      body: ListView(
        padding: const EdgeInsets.all(20),
        children: [
          if (_busy) const LinearProgressIndicator(),
          if (_error != null) ...[
            PyxisErrorBanner(
              error: _error!,
              onDismiss: () => setState(() => _error = null),
            ),
            const SizedBox(height: 12),
          ],
          if (_message != null) ...[
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: p.panel2,
                border: Border.all(color: p.accent.withValues(alpha: 0.45)),
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(_message!),
            ),
            const SizedBox(height: 12),
          ],

          // pyxisOS (C4, LAW-00.5): the anti-evil-maid phrase for this PC.
          if (app.osExposedUuid != null) ...[
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'Phrase for this PC',
                      style: TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      'pyxisOS shows this phrase before you type your '
                      'password on this PC. If it is ever missing here, do '
                      'not unlock.',
                      style: TextStyle(fontSize: 13, color: p.muted),
                    ),
                    const SizedBox(height: 12),
                    FilledButton.tonalIcon(
                      onPressed: () async {
                        await showSavePhraseDialog(context, app);
                        if (mounted) setState(() {});
                      },
                      icon: const PyxisIcon('shield-check'),
                      label: const Text('Set phrase for this PC…'),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 12),
          ],

          // Appearance summary; the full editor lives in AppearanceScreen.
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'Appearance',
                    style: TextStyle(
                      fontSize: 16,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    _appearanceSummary(app),
                    style: TextStyle(fontSize: 13, color: p.muted),
                  ),
                  const SizedBox(height: 12),
                  FilledButton.tonalIcon(
                    onPressed: () async {
                      await Navigator.of(context).push(
                        MaterialPageRoute<void>(
                          builder: (_) => AppearanceScreen(app: app),
                        ),
                      );
                      if (mounted) setState(() {});
                    },
                    icon: const PyxisIcon('sliders-horizontal'),
                    label: const Text('Customize theme & appearance…'),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),

          // General & Auto-lock
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'Auto-lock & Privacy',
                    style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                  ),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<int>(
                    initialValue: _autoLockMinutes,
                    isExpanded: true,
                    decoration: const InputDecoration(
                      labelText: 'Auto-lock after inactivity',
                    ),
                    items: [
                      for (final m in app.settings.autoLockChoices)
                        DropdownMenuItem(
                          value: m,
                          child: Text(m == 0 ? 'Off' : '$m minutes'),
                        ),
                    ],
                    onChanged: (v) {
                      if (v != null) {
                        setState(() => _autoLockMinutes = v);
                        unawaited(_persistSettings());
                      }
                    },
                  ),
                  const SizedBox(height: 8),
                  if (!platform.alwaysLockInBackground)
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      title: const Text('Lock when window is minimized / hidden'),
                      value: _lockWhenHidden,
                      onChanged: (v) {
                        setState(() => _lockWhenHidden = v);
                        unawaited(_persistSettings());
                      },
                    )
                  else
                    const ListTile(
                      contentPadding: EdgeInsets.zero,
                      title: Text('Lock in background'),
                      subtitle: Text('Always enabled on Android.'),
                    ),
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Keep unlocked during video / slideshow playback'),
                    value: _playbackKeepsUnlocked,
                    onChanged: (v) {
                      setState(() => _playbackKeepsUnlocked = v);
                      unawaited(_persistSettings());
                    },
                  ),
                  if (!isPyxisOs) ...[
                    ListenableBuilder(
                      listenable: app,
                      builder: (_, _) => SwitchListTile(
                        contentPadding: EdgeInsets.zero,
                        title: const Text('Remember the vaults you open'),
                        subtitle: const Text(
                          'Shows them on the start screen. Turning this off '
                          'clears that list.',
                        ),
                        value: app.settings.rememberLastVault,
                        onChanged: app.busy || app.listIsLocked
                            ? null
                            : (v) => unawaited(_setRememberVaults(v)),
                      ),
                    ),
                    VaultListSettings(app: app),
                  ],
                  const SizedBox(height: 6),
                  ListenableBuilder(
                    listenable: app.secureClipboard,
                    builder: (_, _) {
                      final rem = app.secureClipboard.remainingSeconds;
                      if (rem == null) {
                        return Text(
                          'Sensitive copies (recovery keys & secure note copy) auto-clear from the clipboard after 30 seconds and immediately on Lock.',
                          style: TextStyle(color: p.muted, fontSize: 12),
                        );
                      }
                      return Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 10,
                          vertical: 8,
                        ),
                        decoration: BoxDecoration(
                          color: p.panel2,
                          border: Border.all(
                            color: p.accent.withValues(alpha: 0.45),
                          ),
                          borderRadius: BorderRadius.circular(8),
                        ),
                        child: Row(
                          children: [
                            Expanded(
                              child: Text(
                                'Clipboard clears in ${rem}s',
                                style: TextStyle(
                                  color: p.accent,
                                  fontWeight: FontWeight.w500,
                                  fontSize: 13,
                                ),
                              ),
                            ),
                            TextButton(
                              onPressed: () =>
                                  unawaited(app.secureClipboard.clearNow()),
                              child: const Text('Clear now'),
                            ),
                          ],
                        ),
                      );
                    },
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 14),

          // Import & Container behavior
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'Imports & Container Growth',
                    style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                  ),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    initialValue: _containerGrow,
                    isExpanded: true,
                    decoration: const InputDecoration(
                      labelText: 'When container runs out of reserved space',
                    ),
                    items: const [
                      DropdownMenuItem(value: 'ask', child: Text('Ask first')),
                      DropdownMenuItem(
                        value: 'auto',
                        child: Text('Grow automatically'),
                      ),
                    ],
                    onChanged: (v) {
                      if (v != null) {
                        setState(() => _containerGrow = v);
                        unawaited(_persistSettings());
                      }
                    },
                  ),
                  const SizedBox(height: 8),
                  SwitchListTile(
                    key: const Key('use-trash'),
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Move deleted files to the trash'),
                    subtitle: const Text(
                      'You can restore them for at least 30 days. Until then '
                      'they stay in the encrypted vault and need space there.',
                    ),
                    value: !_deleteForGood,
                    onChanged: (v) {
                      setState(() => _deleteForGood = !v);
                      unawaited(_persistSettings());
                    },
                  ),
                  if (platform.wipeOriginals) ...[
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      title: const Text(kWipeLabel),
                      subtitle: const Text(kWipeWarning),
                      value: _wipeAfterImport,
                      onChanged: (v) {
                        setState(() => _wipeAfterImport = v);
                        unawaited(_persistSettings());
                      },
                    ),
                  ],
                  if (platform.deleteOriginals) ...[
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      title: const Text('Delete originals after import (plain delete)'),
                      subtitle: const Text(
                        'Android only: asks the system to delete verified originals after import. Not a secure erase.',
                      ),
                      value: _deleteAfterImport,
                      onChanged: (v) {
                        setState(() => _deleteAfterImport = v);
                        unawaited(_persistSettings());
                      },
                    ),
                  ],
                ],
              ),
            ),
          ),

          // Android Biometric Quick Unlock (unlocked)
          if (unlocked && platform.quickUnlock) ...[
            const SizedBox(height: 14),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'Quick unlock with biometrics',
                      style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      qs?.message ?? 'Hardware-backed biometric quick unlock.',
                      style: TextStyle(color: p.muted, fontSize: 13),
                    ),
                    if (qs?.keyLevel != null) ...[
                      const SizedBox(height: 4),
                      Text(
                        'Key storage: ${qs!.keyLevel}',
                        style: TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 12,
                          color: p.muted,
                        ),
                      ),
                    ],
                    const SizedBox(height: 12),
                    if (qs != null && qs.enabled) ...[
                      Wrap(
                        spacing: 10,
                        runSpacing: 8,
                        children: [
                          OutlinedButton(
                            onPressed: _busy ? null : _disableQuickUnlock,
                            child: const Text('Turn off quick unlock'),
                          ),
                          OutlinedButton(
                            onPressed: _busy
                                ? null
                                : () => unawaited(
                                    app.lockVault(requirePassword: true),
                                  ),
                            child: const Text('Lock & require password'),
                          ),
                        ],
                      ),
                    ] else ...[
                      DropdownButtonFormField<String>(
                        initialValue: _quickPreset,
                        isExpanded: true,
                        decoration: const InputDecoration(
                          labelText: 'Quick-unlock security policy',
                        ),
                        items: const [
                          DropdownMenuItem(value: 'strict', child: Text('Strict')),
                          DropdownMenuItem(
                            value: 'balanced',
                            child: Text('Balanced (recommended)'),
                          ),
                          DropdownMenuItem(value: 'relaxed', child: Text('Relaxed')),
                        ],
                        onChanged: (v) {
                          if (v != null) setState(() => _quickPreset = v);
                        },
                      ),
                      SwitchListTile(
                        contentPadding: EdgeInsets.zero,
                        title: const Text('Prompt automatically on unlock screen'),
                        value: _quickAutoPrompt,
                        onChanged: (v) => setState(() => _quickAutoPrompt = v),
                      ),
                      TextField(
                        enableIMEPersonalizedLearning: false,
                        enableSuggestions: false,
                        autocorrect: false,
                        controller: _quickPassCtrl,
                        obscureText: true,
                        decoration: const InputDecoration(
                          labelText: 'Vault password to enable',
                        ),
                      ),
                      const SizedBox(height: 10),
                      FilledButton.icon(
                        onPressed: _busy ? null : _enableQuickUnlock,
                        icon: PyxisIcon(
                          'fingerprint',
                          size: 18,
                          color: p.onAccent,
                        ),
                        label: const Text('Turn on quick unlock'),
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ],

          // Change Password & Rekey (unlocked + writable). In another app, that
          // needs a computer.
          if (unlocked && !readOnly && !isRemote) ...[
            const SizedBox(height: 14),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'Change password',
                      style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 10),
                    TextField(
                      enableIMEPersonalizedLearning: false,
                      enableSuggestions: false,
                      autocorrect: false,
                      controller: _curPassCtrl,
                      obscureText: true,
                      decoration: const InputDecoration(labelText: 'Current password'),
                    ),
                    const SizedBox(height: 10),
                    TextField(
                      enableIMEPersonalizedLearning: false,
                      enableSuggestions: false,
                      autocorrect: false,
                      controller: _newPassCtrl,
                      obscureText: true,
                      decoration: const InputDecoration(labelText: 'New password'),
                    ),
                    const SizedBox(height: 10),
                    TextField(
                      enableIMEPersonalizedLearning: false,
                      enableSuggestions: false,
                      autocorrect: false,
                      controller: _confirmPassCtrl,
                      obscureText: true,
                      decoration: const InputDecoration(labelText: 'Confirm new password'),
                    ),
                    const SizedBox(height: 12),
                    KdfStrengthPicker(
                      choices: app.strengthChoices,
                      selectedId: _strength,
                      estimatesMs: app.kdfEstimatesMs,
                      enabled: !_busy,
                      onChanged: (v) => setState(() => _strength = v),
                    ),
                    const SizedBox(height: 8),
                    if (canRekey)
                      CheckboxListTile(
                        contentPadding: EdgeInsets.zero,
                        value: _alsoRekey,
                        onChanged: (v) => setState(() => _alsoRekey = v ?? false),
                        title: const Text('Also replace master key (Rekey)'),
                        subtitle: const Text(
                          kRekeyOptionHelp,
                          style: TextStyle(fontSize: 12),
                        ),
                      )
                    else
                      Text(
                        'If someone may have the old password and an old '
                        'copy of this vault, $_newMasterKey.',
                        style: TextStyle(color: p.muted, fontSize: 13),
                      ),
                    const SizedBox(height: 10),
                    FilledButton(
                      onPressed: _busy ? null : _submitChangePassword,
                      child: const Text('Change password'),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 14),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'Recovery Key (Emergency Access)',
                      style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      _vaultDetails?.hasRecoveryKey == true
                          ? 'Status: Enabled (Header v3 Slot 2)'
                          : 'Status: Not enabled (off by default)',
                      style: TextStyle(
                        color: _vaultDetails?.hasRecoveryKey == true
                            ? p.success
                            : p.muted,
                        fontWeight: FontWeight.w500,
                        fontSize: 13,
                      ),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      'Optional 256-bit offline recovery key that unlocks this vault if you forget your password or lose your keyfile. '
                      'It is shown once and never saved by Pyxis. Removing a recovery key updates the current header; $_newMasterKey if a printed key may have been exposed and old backups exist.',
                      style: TextStyle(color: p.muted, fontSize: 12.5),
                    ),
                    const SizedBox(height: 12),
                    Wrap(
                      spacing: 10,
                      runSpacing: 8,
                      children: [
                        FilledButton.icon(
                          onPressed: _busy ? null : _generateRecoveryKey,
                          icon: PyxisIcon(
                            'shield-check',
                            size: 16,
                            color: p.onAccent,
                          ),
                          label: Text(
                            _vaultDetails?.hasRecoveryKey == true
                                ? 'Rotate recovery key…'
                                : 'Generate recovery key…',
                          ),
                        ),
                        if (_vaultDetails?.hasRecoveryKey == true)
                          OutlinedButton(
                            onPressed: _busy ? null : _removeRecoveryKey,
                            child: const Text('Remove recovery key…'),
                          ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 14),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'Keyfile Second Factor (2FA)',
                      style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      _vaultDetails?.requiresKeyfile == true
                          ? 'Status: Enabled (Password + Keyfile)'
                          : 'Status: Disabled (Password only)',
                      style: TextStyle(
                        color: _vaultDetails?.requiresKeyfile == true
                            ? p.success
                            : p.muted,
                        fontWeight: FontWeight.w500,
                        fontSize: 13,
                      ),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      'Mixes SHA-256 of any chosen file into the vault key-encryption key. Keep a separate backup of your keyfile — losing it without a recovery key means permanent loss of access.',
                      style: TextStyle(color: p.muted, fontSize: 12.5),
                    ),
                    const SizedBox(height: 12),
                    ListenableBuilder(
                      listenable: app,
                      builder: (_, _) => Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Wrap(
                            spacing: 8,
                            runSpacing: 8,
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
                          const SizedBox(height: 10),
                          Wrap(
                            spacing: 10,
                            runSpacing: 8,
                            children: [
                              FilledButton(
                                onPressed:
                                    (_busy || app.pendingKeyfileName == null)
                                    ? null
                                    : _attachPendingKeyfile,
                                child: Text(
                                  _vaultDetails?.requiresKeyfile == true
                                      ? 'Replace keyfile…'
                                      : 'Enable keyfile 2FA…',
                                ),
                              ),
                              if (_vaultDetails?.requiresKeyfile == true)
                                OutlinedButton(
                                  onPressed: _busy ? null : _removeKeyfile,
                                  child: const Text('Remove keyfile 2FA…'),
                                ),
                            ],
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ),
            if (canRekey) ...[
              const SizedBox(height: 14),
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text(
                        'Replace vault master key (Rekey)',
                        style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        sizeHint.text,
                        style: TextStyle(
                          color: sizeHint.short ? p.warning : p.muted,
                          fontSize: 13,
                        ),
                      ),
                      const SizedBox(height: 10),
                      OutlinedButton(
                        onPressed: _busy ? null : _runStandaloneRekey,
                        child: const Text('Rekey vault…'),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ],

          // About & Diagnostics
          const SizedBox(height: 14),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'About Pyxis',
                    style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                  ),
                  const SizedBox(height: 8),
                  Text('Version: ${app.appInfo.version} (${app.appInfo.git})'),
                  Text('License: ${app.appInfo.license}'),
                  if (unlocked && _vaultDetails != null)
                    Text(
                      _vaultDetails!.memoryLocked
                          ? 'Master key memory lock: Active (mlock / VirtualLock)'
                          : 'Master key memory lock: Unavailable (OS limit)',
                      style: TextStyle(
                        color: _vaultDetails!.memoryLocked
                            ? p.success
                            : p.muted,
                      ),
                    ),
                  if (app.appInfo.configFile != null)
                    SelectableText(
                      'Settings file: ${app.appInfo.configFile}',
                      style: TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 12,
                        color: p.muted,
                      ),
                    ),
                  if (widget.onOpenDiagnostics != null) ...[
                    const SizedBox(height: 12),
                    OutlinedButton(
                      onPressed: widget.onOpenDiagnostics,
                      child: const Text('Open Diagnostics log'),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _PasswordPromptDialog extends StatefulWidget {
  const _PasswordPromptDialog({
    required this.title,
    required this.message,
    required this.confirmLabel,
  });

  final String title;
  final String message;
  final String confirmLabel;

  @override
  State<_PasswordPromptDialog> createState() => _PasswordPromptDialogState();
}

class _PasswordPromptDialogState extends State<_PasswordPromptDialog> {
  final TextEditingController _ctrl = TextEditingController();

  @override
  void dispose() {
    _ctrl.clear();
    _ctrl.dispose();
    super.dispose();
  }

  void _submit() {
    Navigator.of(context).pop(_ctrl.text);
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(widget.title),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(widget.message),
          const SizedBox(height: 12),
          TextField(
            enableIMEPersonalizedLearning: false,
            enableSuggestions: false,
            autocorrect: false,
            controller: _ctrl,
            obscureText: true,
            autofocus: true,
            decoration: const InputDecoration(
              labelText: 'Current vault password',
            ),
            onSubmitted: (_) => _submit(),
          ),
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: _submit,
          child: Text(widget.confirmLabel),
        ),
      ],
    );
  }
}
