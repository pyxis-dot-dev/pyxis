import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/kdf_text.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/auth_screens.dart';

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
  late String _containerGrow;

  FfiVaultSize? _vaultSize;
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
    _containerGrow = s.containerGrow;
  }

  Future<void> _loadVaultSize() async {
    try {
      final sz = await widget.app.backend.vaultSize();
      if (mounted) setState(() => _vaultSize = sz);
    } catch (_) {}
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
      ),
    );
    if (mounted) {
      setState(() {
        _syncFromSettings();
        _message = 'Settings saved.';
      });
    }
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
    try {
      await widget.app.backend.changePassword(
        currentPassword: cur,
        newPassword: next,
        strength: _strength,
      );
      if (_alsoRekey) {
        try {
          final res = await widget.app.backend.rekeyVault(next);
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
        setState(() => _message = kPasswordChanged.join('\n\n'));
      }
      _curPassCtrl.clear();
      _newPassCtrl.clear();
      _confirmPassCtrl.clear();
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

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
    try {
      final res = await widget.app.backend.rekeyVault(pass);
      await widget.app.refreshVault();
      if (mounted) setState(() => _message = describeRekey(res));
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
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
    final app = widget.app;
    final platform = app.platformInfo;
    final unlocked = app.screen == AppScreen.vault;
    final readOnly = app.vaultInfo?.readOnly ?? false;
    final qs = app.quickStatus;
    final sizeHint = rekeySizeHint(_vaultSize);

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
                color: PyxisColors.panel2,
                border: Border.all(color: PyxisColors.accent.withValues(alpha: 0.45)),
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(_message!),
            ),
            const SizedBox(height: 12),
          ],

          // Appearance (Midnight Slate vs. AMOLED Pure Black & accent color)
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'Appearance',
                    style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                  ),
                  const SizedBox(height: 12),
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('AMOLED pure black background'),
                    subtitle: const Text(
                      'Uses #000000 surfaces for higher contrast and OLED battery savings.',
                    ),
                    value: app.surfaceTheme == PyxisSurfaceTheme.amoled,
                    onChanged: (v) {
                      app.setSurfaceTheme(
                        v ? PyxisSurfaceTheme.amoled : PyxisSurfaceTheme.midnight,
                      );
                      setState(() {});
                    },
                  ),
                  const SizedBox(height: 8),
                  const Text(
                    'Accent color',
                    style: TextStyle(fontSize: 13, color: PyxisColors.muted),
                  ),
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      for (final preset in PyxisAccentPreset.values)
                        ChoiceChip(
                          avatar: Container(
                            width: 14,
                            height: 14,
                            decoration: BoxDecoration(
                              color: PyxisPalette.accentColorFor(preset),
                              shape: BoxShape.circle,
                            ),
                          ),
                          label: Text(PyxisPalette.accentLabel(preset)),
                          selected: app.accentPreset == preset,
                          onSelected: (_) {
                            app.setAccentPreset(preset);
                            setState(() {});
                          },
                        ),
                    ],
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
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Remember last opened vault folder'),
                    value: _rememberLastVault,
                    onChanged: (v) {
                      setState(() => _rememberLastVault = v);
                      unawaited(_persistSettings());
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
                      style: const TextStyle(color: PyxisColors.muted, fontSize: 13),
                    ),
                    if (qs?.keyLevel != null) ...[
                      const SizedBox(height: 4),
                      Text(
                        'Key storage: ${qs!.keyLevel}',
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 12,
                          color: PyxisColors.muted,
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
                        controller: _quickPassCtrl,
                        obscureText: true,
                        decoration: const InputDecoration(
                          labelText: 'Vault password to enable',
                        ),
                      ),
                      const SizedBox(height: 10),
                      FilledButton.icon(
                        onPressed: _busy ? null : _enableQuickUnlock,
                        icon: const PyxisIcon(
                          'fingerprint',
                          size: 18,
                          color: PyxisColors.onAccent,
                        ),
                        label: const Text('Turn on quick unlock'),
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ],

          // Change Password & Rekey (unlocked + writable)
          if (unlocked && !readOnly) ...[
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
                      controller: _curPassCtrl,
                      obscureText: true,
                      decoration: const InputDecoration(labelText: 'Current password'),
                    ),
                    const SizedBox(height: 10),
                    TextField(
                      controller: _newPassCtrl,
                      obscureText: true,
                      decoration: const InputDecoration(labelText: 'New password'),
                    ),
                    const SizedBox(height: 10),
                    TextField(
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
                    CheckboxListTile(
                      contentPadding: EdgeInsets.zero,
                      value: _alsoRekey,
                      onChanged: (v) => setState(() => _alsoRekey = v ?? false),
                      title: const Text('Also replace master key (Rekey)'),
                      subtitle: const Text(
                        kRekeyOptionHelp,
                        style: TextStyle(fontSize: 12),
                      ),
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
                      'Replace vault master key (Rekey)',
                      style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      sizeHint.text,
                      style: TextStyle(
                        color: sizeHint.short
                            ? PyxisColors.warning
                            : PyxisColors.muted,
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
                  if (app.appInfo.configFile != null)
                    SelectableText(
                      'Settings file: ${app.appInfo.configFile}',
                      style: const TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 12,
                        color: PyxisColors.muted,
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
