import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/vault_dialogs.dart';

/// Settings for the start screen's list of vaults: a password of its own, and
/// clearing it. Not for pyxisOS and the TV app.
class VaultListSettings extends StatelessWidget {
  const VaultListSettings({super.key, required this.app});

  final PyxisAppController app;

  Future<void> _setPassword(BuildContext context) async {
    final typed = await _askForPasswords(
      context,
      title: 'Lock the list of vaults',
      text:
          'Without this password, Pyxis doesn\'t show which vaults you have, '
          'where they are and what you call them. It protects no vault: each '
          'has its own password. Nobody can recover it, but you can reset the '
          'list and add your vaults again.',
      action: 'Set password',
    );
    if (typed != null) await app.enableListLock(typed.password);
  }

  Future<void> _changePassword(BuildContext context) async {
    final typed = await _askForPasswords(
      context,
      title: 'Change the list\'s password',
      askForOld: true,
      action: 'Change password',
    );
    if (typed == null) return;
    await app.changeListPassword(old: typed.old, new_: typed.password);
  }

  Future<void> _setQuickUnlock(BuildContext context, bool on) async {
    if (!on) {
      await app.disableListQuickUnlock();
      return;
    }
    final typed = await _askForPasswords(
      context,
      title: 'Unlock the list with your fingerprint',
      text:
          'Type the list\'s password once more. Pyxis still asks for it from '
          'time to time.',
      askForNew: false,
      action: 'Turn on',
    );
    if (typed != null) await app.enableListQuickUnlock(typed.old);
  }

  Future<void> _clear(BuildContext context) async {
    if (await confirmForgetAllVaults(context)) await app.forgetAllVaults();
  }

  Future<({String old, String password})?> _askForPasswords(
    BuildContext context, {
    required String title,
    required String action,
    String text = '',
    bool askForOld = false,
    bool askForNew = true,
  }) => showDialog<({String old, String password})>(
    context: context,
    builder: (_) => _ListPasswordDialog(
      title: title,
      text: text,
      action: action,
      askForOld: askForOld || !askForNew,
      askForNew: askForNew,
      minChars: app.appInfo.minPasswordChars.toInt(),
    ),
  );

  Widget _entry(
    String title,
    String subtitle,
    String button,
    VoidCallback? action,
  ) => ListTile(
    contentPadding: EdgeInsets.zero,
    title: Text(title),
    subtitle: Text(subtitle),
    trailing: OutlinedButton(
      onPressed: app.busy ? null : action,
      child: Text(button),
    ),
  );

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: app,
    builder: (context, _) {
      final remembers = app.settings.rememberLastVault;
      final quick = app.listQuickStatus;
      if (app.listIsLocked) {
        return const ListTile(
          contentPadding: EdgeInsets.zero,
          title: Text('The list of vaults is locked'),
          subtitle: Text(
            'Unlock it on the start screen to change anything about it. What '
            'you open now isn\'t put on it.',
          ),
        );
      }
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (app.error != null)
            PyxisErrorBanner(error: app.error!, onDismiss: app.clearError),
          if (!app.listIsUnlocked)
            _entry(
              'Password for the list of vaults',
              remembers
                  ? 'Hides which vaults you have, their places and names.'
                  : 'Pyxis remembers no vaults now, so there is no list.',
              'Set…',
              remembers ? () => unawaited(_setPassword(context)) : null,
            )
          else ...[
            _entry(
              'Password for the list of vaults',
              'On. The start screen shows no vault until you type it.',
              'Change…',
              () => unawaited(_changePassword(context)),
            ),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('Lock the list together with a vault'),
              value: app.vaultList.lockWithVault,
              onChanged: app.busy
                  ? null
                  : (on) => unawaited(app.setLockListWithVault(on)),
            ),
            if (quick != null)
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: const Text('Unlock the list with your fingerprint'),
                subtitle: quick.message.isEmpty ? null : Text(quick.message),
                value: quick.enabled,
                onChanged: app.busy
                    ? null
                    : (on) => unawaited(_setQuickUnlock(context, on)),
              ),
            _entry(
              'Take the password off',
              'The list is then saved where anybody who uses this device can '
                  'read it.',
              'Turn off',
              () => unawaited(app.disableListLock()),
            ),
          ],
          if (remembers)
            _entry(
              'Clear the list',
              'The vaults themselves stay where they are.',
              'Clear…',
              () => unawaited(_clear(context)),
            ),
        ],
      );
    },
  );
}

/// Asks for the old password of the list, a new one twice, or both.
class _ListPasswordDialog extends StatefulWidget {
  const _ListPasswordDialog({
    required this.title,
    required this.text,
    required this.action,
    required this.askForOld,
    required this.askForNew,
    required this.minChars,
  });

  final String title;
  final String text;
  final String action;
  final bool askForOld;
  final bool askForNew;
  final int minChars;

  @override
  State<_ListPasswordDialog> createState() => _ListPasswordDialogState();
}

class _ListPasswordDialogState extends State<_ListPasswordDialog> {
  final TextEditingController _old = TextEditingController();
  final TextEditingController _new = TextEditingController();
  final TextEditingController _again = TextEditingController();
  String? _problem;

  @override
  void dispose() {
    for (final field in [_old, _new, _again]) {
      field.clear();
      field.dispose();
    }
    super.dispose();
  }

  void _submit() {
    final problem = widget.askForOld && _old.text.isEmpty
        ? 'Type the password that the list has now.'
        : !widget.askForNew
        ? null
        : _new.text.runes.length < widget.minChars
        ? 'Use at least ${widget.minChars} characters.'
        : _new.text != _again.text
        ? 'The two passwords do not match.'
        : null;
    if (problem != null) {
      setState(() => _problem = problem);
      return;
    }
    Navigator.of(context).pop((old: _old.text, password: _new.text));
  }

  Widget _field(
    String label,
    TextEditingController text, {
    bool first = false,
  }) => Padding(
    padding: const EdgeInsets.only(top: 12),
    child: TextField(
      enableIMEPersonalizedLearning: false,
      enableSuggestions: false,
      autocorrect: false,
      controller: text,
      obscureText: true,
      autofocus: first,
      decoration: InputDecoration(labelText: label),
      onSubmitted: (_) => _submit(),
    ),
  );

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return AlertDialog(
      title: Text(widget.title),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (widget.text.isNotEmpty) Text(widget.text),
            if (widget.askForOld)
              _field('Password of the list', _old, first: true),
            if (widget.askForNew) ...[
              _field(
                'New password (min ${widget.minChars} characters)',
                _new,
                first: !widget.askForOld,
              ),
              _field('Confirm password', _again),
            ],
            if (_problem != null) ...[
              const SizedBox(height: 12),
              Text(_problem!, style: TextStyle(color: p.danger)),
            ],
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(onPressed: _submit, child: Text(widget.action)),
      ],
    );
  }
}
