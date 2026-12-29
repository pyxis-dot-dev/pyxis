import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/pyxis_os_import_screen.dart';
import 'package:pyxis/features/auth/pyxis_os_recover_screen.dart';
import 'package:pyxis/platform/pyxis_os.dart';
import 'package:pyxis/platform/pyxis_os_import.dart';
import 'package:pyxis/platform/pyxis_os_sticks.dart';

/// pyxisOS start screen body (F9): USB sticks are blocked until the user
/// allows one (LAW-03.7); its volumes are mounted read-only (LAW-03.3) and
/// the vault folders on them are listed.
class PyxisOsSticksPanel extends StatefulWidget {
  const PyxisOsSticksPanel({
    super.key,
    required this.controller,
    this.loadSticks = listSticks,
    this.allowStickFn = allowStick,
    this.loadVolumes = findVolumes,
    this.loadMountedVolumes = listMountedVolumes,
    this.ejectVolumeFn = ejectVolume,
  });

  final PyxisAppController controller;
  final Future<List<PyxisOsStick>> Function() loadSticks;
  final Future<void> Function(int id) allowStickFn;
  final Future<List<PyxisOsVolume>> Function({
    Duration wait,
    Set<String> known,
  })
  loadVolumes;

  /// Like [loadVolumes], but mounts nothing.
  final Future<List<PyxisOsVolume>> Function() loadMountedVolumes;
  final Future<bool> Function(String uuid) ejectVolumeFn;

  @override
  State<PyxisOsSticksPanel> createState() => _PyxisOsSticksPanelState();
}

class _PyxisOsSticksPanelState extends State<PyxisOsSticksPanel> {
  List<PyxisOsStick> _sticks = const [];
  List<PyxisOsVolume> _volumes = const [];
  bool _working = false;
  String? _message;
  bool _messageIsProblem = true;

  /// The volume of the stick allowed last; its first vault gets the focus.
  String? _newestUuid;

  /// The next step for a keyboard-only user: the first vault that can be
  /// opened, else the first stick that can be allowed. Focused after every
  /// action, once the buttons are enabled again.
  final FocusNode _nextStep = FocusNode(debugLabel: 'pyxisOS next step');

  /// Focused after an eject that leaves no next step.
  final FocusNode _lookAgain = FocusNode(debugLabel: 'pyxisOS look again');

  Iterable<PyxisOsStick> get _blocked =>
      _sticks.where((s) => !s.bootMedium && !s.allowed);

  PyxisOsVault? get _firstVault {
    final openable = _volumes
        .expand((volume) => volume.vaults)
        .where((vault) => vault.writable);
    return openable.where((vault) => vault.uuid == _newestUuid).firstOrNull ??
        openable.firstOrNull;
  }

  PyxisOsStick? get _firstStick => _firstVault == null
      ? _blocked.where((s) => s.storageOnly).firstOrNull
      : null;

  @override
  void initState() {
    super.initState();
    unawaited(_refresh());
  }

  @override
  void dispose() {
    _nextStep.dispose();
    _lookAgain.dispose();
    super.dispose();
  }

  void _focusNextStep() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && _nextStep.context != null && _nextStep.canRequestFocus) {
        _nextStep.requestFocus();
      }
    });
    WidgetsBinding.instance.scheduleFrame();
  }

  Future<void> _run(Future<void> Function() action) async {
    if (_working || !mounted) return;
    setState(() {
      _working = true;
      _message = null;
      _messageIsProblem = true;
    });
    try {
      await action();
    } on SysdError catch (e) {
      _message = e.message;
    } catch (_) {
      _message = 'pyxisOS could not reach the system service. Try again.';
    } finally {
      if (mounted) {
        setState(() => _working = false);
        _focusNextStep();
      }
    }
  }

  void _show(List<PyxisOsStick> sticks, List<PyxisOsVolume> volumes) {
    if (!mounted) return;
    widget.controller.osVolumes = volumes;
    setState(() {
      _sticks = sticks;
      _volumes = volumes;
    });
  }

  Future<void> _load() async {
    final sticks = await widget.loadSticks();
    final volumes = sticks.any((s) => s.allowed)
        ? await widget.loadVolumes(wait: Duration.zero)
        : const <PyxisOsVolume>[];
    _show(sticks, volumes);
  }

  Future<void> _refresh() => _run(_load);

  Future<void> _eject(PyxisOsVolume volume) async {
    await _run(() async {
      final bool blocked;
      try {
        blocked = await widget.ejectVolumeFn(volume.uuid);
      } catch (_) {
        await _load();
        rethrow;
      }
      // A stick with another volume stays allowed, and [_load] would mount
      // the ejected one again.
      final sticks = await widget.loadSticks();
      final anyAllowed = sticks.any((s) => s.allowed);
      _show(
        sticks,
        anyAllowed
            ? await widget.loadMountedVolumes()
            : const <PyxisOsVolume>[],
      );
      _messageIsProblem = !blocked && anyAllowed;
      _message = _messageIsProblem
          ? 'This volume is closed, but pyxisOS did not block its USB stick '
                'again. If the stick has another volume here, eject that one '
                'too before you unplug it.'
          : 'You can unplug the USB stick now.';
    });
    if (mounted && _firstVault == null && _firstStick == null) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _lookAgain.requestFocus();
      });
    }
  }

  Future<void> _allow(PyxisOsStick stick) => _run(() async {
    final known = {for (final volume in _volumes) volume.uuid};
    await widget.allowStickFn(stick.id);
    final volumes = await widget.loadVolumes(known: known);
    final sticks = await widget.loadSticks();
    if (!mounted) return;
    widget.controller.osVolumes = volumes;
    setState(() {
      _sticks = sticks;
      _volumes = volumes;
      _newestUuid = volumes
          .where((volume) => !known.contains(volume.uuid))
          .firstOrNull
          ?.uuid;
      if (volumes.every((volume) => known.contains(volume.uuid))) {
        _message =
            'pyxisOS found nothing it can open on this stick. It reads '
            'FAT32, exFAT and ext4 volumes.';
      }
    });
  });

  Future<void> _newVault(PyxisOsVolume volume) async {
    final nameCtrl = TextEditingController();
    final name = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('New vault on this stick'),
        content: TextField(
          enableIMEPersonalizedLearning: false,
          controller: nameCtrl,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: 'Vault name',
            hintText: 'Photos',
          ),
          onSubmitted: (v) => Navigator.of(ctx).pop(v.trim()),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(nameCtrl.text.trim()),
            child: const Text('Continue'),
          ),
        ],
      ),
    );
    nameCtrl.dispose();
    if (name == null || name.isEmpty) return;
    await _run(() async {
      await widget.controller.createOsVault(volume, name);
      await _reloadOnStart();
    });
  }

  /// A failed action may have unmounted the stick (sysd ends an exposure
  /// together with its read-only mount).
  Future<void> _reloadOnStart() async {
    if (mounted && widget.controller.screen == AppScreen.start) await _load();
  }

  Future<void> _openTool(Future<void> Function() open) async {
    await open();
    await _run(_reloadOnStart);
  }

  Widget _vaultRow(PyxisOsVault vault, bool busy) {
    final p = PyxisPalette.of(context);
    final c = widget.controller;
    final importTargets = writableImportTargets(vault, _volumes);
    final canRecover = writableRecoverTargets(vault, _volumes).isNotEmpty;
    final place = vault.writable
        ? 'On a USB stick'
        : 'On a USB stick (ext4: read-only for now)';
    return Row(
      children: [
        Expanded(
          child: ListTile(
            focusNode: identical(vault, _firstVault) ? _nextStep : null,
            leading: const PyxisIcon('lock', size: 18),
            title: Text(vault.directory),
            subtitle: Text(
              vault.hasPhraseFiles
                  ? '$place · Phrase folder found, not checked yet'
                  : place,
              style: TextStyle(color: p.muted, fontSize: 12),
            ),
            onTap: busy || !vault.writable
                ? null
                : () => unawaited(c.openOsVault(vault)),
          ),
        ),
        if (importTargets.isNotEmpty || canRecover)
          _MoreActionsButton(
            busy: busy,
            actions: [
              if (importTargets.isNotEmpty)
                (
                  label: 'Import to another stick',
                  icon: 'folder-input',
                  run: () => unawaited(
                    _openTool(
                      () => openPyxisOsImportScreen(
                        context,
                        controller: c,
                        source: vault,
                        targets: importTargets,
                      ),
                    ),
                  ),
                ),
              if (canRecover)
                (
                  label: 'Recover damaged vault',
                  icon: 'rotate-ccw',
                  run: () => unawaited(
                    _openTool(
                      () => openPyxisOsRecoverScreen(
                        context,
                        controller: c,
                        source: vault,
                      ),
                    ),
                  ),
                ),
            ],
          ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final c = widget.controller;
    final busy = _working || c.busy;
    final userSticks = _sticks.where((s) => !s.bootMedium).toList();
    final hasBootMedium = _sticks.any((s) => s.bootMedium);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        for (final volume in _volumes) ...[
          Card(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 4, 8, 0),
                  child: Row(
                    children: [
                      Expanded(
                        child: Text(
                          volume.label,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            color: p.muted,
                            fontSize: 12,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                      TextButton(
                        onPressed: busy
                            ? null
                            : () => unawaited(_eject(volume)),
                        child: const Text('Eject'),
                      ),
                    ],
                  ),
                ),
                for (final vault in volume.vaults) _vaultRow(vault, busy),
                for (final name in volume.syncedVaults)
                  ListTile(
                    enabled: false,
                    leading: const PyxisIcon('lock', size: 18),
                    title: Text(name),
                    subtitle: const Text(
                      "Made for a synced folder. pyxisOS can't open such "
                      'vaults yet.',
                      style: TextStyle(fontSize: 12),
                    ),
                  ),
                if (volume.vaults.isEmpty && volume.syncedVaults.isEmpty)
                  Padding(
                    padding: const EdgeInsets.all(14),
                    child: Text(
                      'No vault on this stick yet.',
                      style: TextStyle(color: p.muted, fontSize: 13),
                    ),
                  ),
                if (volume.writable)
                  Padding(
                    padding: const EdgeInsets.fromLTRB(12, 0, 12, 12),
                    child: OutlinedButton.icon(
                      onPressed: busy ? null : () => _newVault(volume),
                      icon: const PyxisIcon('folder-plus', size: 18),
                      label: const Text('New vault on this stick'),
                    ),
                  ),
              ],
            ),
          ),
          const SizedBox(height: 12),
        ],
        for (final stick in _blocked)
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: OutlinedButton.icon(
              focusNode: identical(stick, _firstStick) ? _nextStep : null,
              onPressed: busy || !stick.storageOnly
                  ? null
                  : () => _allow(stick),
              icon: const PyxisIcon('folder', size: 18),
              label: Text(
                stick.storageOnly
                    ? 'Use ${stick.label}'
                    : '${stick.label} is not only a storage device',
              ),
            ),
          ),
        if (userSticks.isEmpty && !_working)
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: Text(
              'Plug in the USB stick with your vault.',
              textAlign: TextAlign.center,
              style: TextStyle(color: p.muted, fontSize: 13),
            ),
          ),
        if (hasBootMedium && !_working)
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: Text(
              'pyxisOS boot stick (no vaults)',
              textAlign: TextAlign.center,
              style: TextStyle(color: p.muted, fontSize: 12),
            ),
          ),
        if (_message != null)
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: Text(
              _message!,
              textAlign: TextAlign.center,
              style: TextStyle(
                color: _messageIsProblem ? p.warning : p.success,
                fontSize: 13,
              ),
            ),
          ),
        TextButton.icon(
          focusNode: _lookAgain,
          onPressed: busy ? null : _refresh,
          icon: _working
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const PyxisIcon('rotate-cw', size: 16),
          label: const Text('Look for sticks again'),
        ),
      ],
    );
  }
}

typedef _VaultAction = ({String label, String icon, VoidCallback run});

/// The less common actions for one vault. Opening it focuses the first one.
class _MoreActionsButton extends StatefulWidget {
  const _MoreActionsButton({required this.busy, required this.actions});

  final bool busy;
  final List<_VaultAction> actions;

  @override
  State<_MoreActionsButton> createState() => _MoreActionsButtonState();
}

class _MoreActionsButtonState extends State<_MoreActionsButton> {
  final FocusNode _button = FocusNode(debugLabel: 'More actions');

  @override
  void dispose() {
    _button.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => MenuAnchor(
    childFocusNode: _button,
    menuChildren: [
      for (final (i, action) in widget.actions.indexed)
        MenuItemButton(
          autofocus: i == 0,
          leadingIcon: PyxisIcon(action.icon, size: 16),
          onPressed: widget.busy ? null : action.run,
          child: Text(action.label),
        ),
    ],
    builder: (context, menu, _) => IconButton(
      focusNode: _button,
      icon: const Icon(Icons.more_vert, size: 20),
      tooltip: 'More actions',
      onPressed: widget.busy
          ? null
          : () => menu.isOpen ? menu.close() : menu.open(),
    ),
  );
}

/// LAW-04.6: the user's phrase (or why there is none), above the password.
class PhraseNotice extends StatelessWidget {
  const PhraseNotice({super.key, required this.result});

  /// Null while sysd is still asked.
  final PhraseResult? result;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final r = result;
    if (r == null) {
      return Padding(
        padding: const EdgeInsets.only(bottom: 16),
        child: Text(
          'Checking your phrase…',
          textAlign: TextAlign.center,
          style: TextStyle(color: p.muted, fontSize: 13),
        ),
      );
    }
    final shown = r.state == 'shown' && r.phrase != null;
    final (title, body) = switch (r.state) {
      'shown' => ('Your phrase', ''),
      'none_saved' => (
        'No phrase saved for this vault',
        'After unlocking, you can save a phrase in Settings. pyxisOS then '
            'shows it here on this PC, which proves the stick was not '
            'replaced.',
      ),
      'no_tpm' => (
        'This PC cannot show your phrase',
        'It has no security chip (TPM), so pyxisOS cannot prove this stick '
            'is genuine here.',
      ),
      _ => (
        'Your phrase could not be shown',
        'This is expected on a PC where you never saved it. On a PC where '
            'you saw your phrase before, a missing phrase means: do not '
            'unlock. The stick or this PC may have been tampered with.',
      ),
    };
    final color = shown ? p.success : p.warning;
    return Padding(
      padding: const EdgeInsets.only(bottom: 16),
      child: Container(
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: color.withValues(alpha: 0.12),
          border: Border.all(color: color.withValues(alpha: 0.45)),
          borderRadius: BorderRadius.circular(8),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              title,
              style: TextStyle(
                color: color,
                fontWeight: FontWeight.w700,
                fontSize: 13,
              ),
            ),
            const SizedBox(height: 4),
            if (shown)
              SelectableText.rich(
                TextSpan(
                  text: r.phrase,
                  style: TextStyle(color: p.text, fontSize: 18),
                ),
              )
            else
              Text(body, style: TextStyle(color: p.text, fontSize: 13)),
          ],
        ),
      ),
    );
  }
}

/// Settings while a vault on a stick is unlocked: save the phrase (LAW-00.5).
Future<void> showSavePhraseDialog(
  BuildContext context,
  PyxisAppController controller,
) async {
  final ctrl = TextEditingController();
  String? problem;
  var saving = false;
  await showDialog<void>(
    context: context,
    builder: (ctx) => StatefulBuilder(
      builder: (ctx, setDialogState) {
        // Save button and Enter in the field (keyboard-only kiosk, F9).
        Future<void> submit() async {
          if (saving) return;
          final text = ctrl.text.trim();
          if (text.isEmpty) {
            setDialogState(() => problem = 'Type a phrase.');
            return;
          }
          setDialogState(() {
            saving = true;
            problem = null;
          });
          try {
            await controller.saveOsPhrase(text);
            if (ctx.mounted) Navigator.of(ctx).pop();
          } on SysdError catch (e) {
            setDialogState(() {
              saving = false;
              problem = e.message;
            });
          } catch (_) {
            setDialogState(() {
              saving = false;
              problem = 'The phrase was not saved. Try again.';
            });
          }
        }

        return AlertDialog(
        title: const Text('Your phrase for this PC'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'pyxisOS seals this phrase to this PC and shows it before you '
              'type your password. If you ever do not see it on this PC, '
              'do not unlock. Pick something you will recognize; it is not '
              'a password.',
            ),
            const SizedBox(height: 12),
            TextField(
              enableIMEPersonalizedLearning: false,
              controller: ctrl,
              autofocus: true,
              maxLength: 128,
              textInputAction: TextInputAction.done,
              onSubmitted: (_) => unawaited(submit()),
              decoration: InputDecoration(
                labelText: 'Phrase',
                errorText: problem,
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: saving ? null : () => Navigator.of(ctx).pop(),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: saving ? null : () => unawaited(submit()),
            child: const Text('Save'),
          ),
        ],
      );
      },
    ),
  );
  ctrl.clear();
  ctrl.dispose();
}

/// LAW-05.3: Ctrl+Alt+Escape anywhere in the app runs the panic lock. A
/// global keyboard handler, so it works whatever has focus (dialogs too).
class PanicHotkey extends StatefulWidget {
  const PanicHotkey({
    super.key,
    required this.controller,
    required this.child,
  });

  final PyxisAppController controller;
  final Widget child;

  @override
  State<PanicHotkey> createState() => _PanicHotkeyState();
}

class _PanicHotkeyState extends State<PanicHotkey> {
  @override
  void initState() {
    super.initState();
    if (kPyxisOs) HardwareKeyboard.instance.addHandler(_onKey);
  }

  @override
  void dispose() {
    if (kPyxisOs) HardwareKeyboard.instance.removeHandler(_onKey);
    super.dispose();
  }

  bool _onKey(KeyEvent event) {
    if (event is! KeyDownEvent ||
        event.logicalKey != LogicalKeyboardKey.escape) {
      return false;
    }
    final keys = HardwareKeyboard.instance;
    if (!keys.isControlPressed || !keys.isAltPressed) return false;
    unawaited(widget.controller.panic());
    return true;
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
