import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';

/// At most this much of a name is kept (`MAX_LABEL_CHARS` in Rust).
const int kMaxVaultLabelChars = 64;

Future<bool> _confirm(
  BuildContext context, {
  required String title,
  required String text,
  required String action,
}) async {
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Text(title),
      content: SingleChildScrollView(child: Text(text)),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () => Navigator.of(ctx).pop(true),
          child: Text(action),
        ),
      ],
    ),
  );
  return confirmed ?? false;
}

Future<bool> confirmMoveVault(BuildContext context, FfiVaultItem vault) =>
    _confirm(
      context,
      title: 'Move "${vault.name}"?',
      text:
          'Pyxis copies the vault to the folder you choose next, then deletes '
          'it here.\n\nIf a sync app keeps this folder, let it finish first, on '
          'your other devices too: what arrives after the move stays in the '
          'old folder.',
      action: 'Choose folder…',
    );

Future<bool> confirmForgetVault(BuildContext context, FfiVaultItem vault) =>
    _confirm(
      context,
      title: 'Remove "${vault.name}" from the list?',
      text:
          'The vault itself stays where it is, and you can add it again. Its '
          'quick unlock, if you use it, is turned off.',
      action: 'Remove',
    );

Future<bool> confirmForgetAllVaults(BuildContext context) => _confirm(
  context,
  title: 'Clear the list of vaults?',
  text:
      'The vaults themselves stay where they are, and you can add them again. '
      'What Pyxis has downloaded of vaults on a server is deleted.',
  action: 'Clear list',
);

Future<bool> confirmResetList(BuildContext context) => _confirm(
  context,
  title: 'Reset the list of vaults?',
  text:
      'Without its password the list can\'t be read, by nobody. Resetting '
      'makes a new, empty one.\n\nYour vaults stay where they are, with the '
      'passwords they have. Add them again with "Existing vault…".',
  action: 'Reset list',
);

/// Asks for the name of [vault] on the list. Empty for that of its folder,
/// null if it was cancelled.
Future<String?> askForVaultLabel(BuildContext context, FfiVaultItem vault) =>
    showDialog<String>(
      context: context,
      builder: (_) => _TextDialog(
        title: 'Rename "${vault.name}"',
        text:
            'Only on this list. The vault\'s folder is still called '
            '"${vault.folderName}". Leave it empty to use that name.',
        label: 'Name',
        initial: vault.name == vault.folderName ? '' : vault.name,
        maxLength: kMaxVaultLabelChars,
        action: 'Rename',
      ),
    );

/// Asks for the name of the vault's folder to delete it. Returns what was
/// typed, or null.
Future<String?> confirmDeleteVault(BuildContext context, FfiVaultItem vault) =>
    showDialog<String>(
      context: context,
      builder: (_) => _TextDialog(
        title: 'Delete "${vault.name}" for good?',
        text:
            'This deletes the vault from this device, with everything in it. '
            'It can\'t be undone, and Pyxis has no copy.\n\n'
            '${vault.place.isEmpty ? '' : 'It is in: ${vault.place}\n\n'}'
            '${vault.synced ? 'This vault is made for a synced folder: a sync '
                      'app deletes it on your other devices too.\n\n' : ''}'
            'Type the name of its folder, ${vault.folderName}, to delete it.',
        label: 'Name of the folder',
        mustBe: vault.folderName,
        action: 'Delete vault',
        dangerous: true,
      ),
    );

/// Asks for a line of text. It owns its text controller, because it still
/// fades out when it has an answer.
class _TextDialog extends StatefulWidget {
  const _TextDialog({
    required this.title,
    required this.text,
    required this.label,
    required this.action,
    this.initial = '',
    this.maxLength,
    this.mustBe,
    this.dangerous = false,
  });

  final String title;
  final String text;
  final String label;
  final String action;
  final String initial;
  final int? maxLength;

  /// What has to be typed.
  final String? mustBe;
  final bool dangerous;

  @override
  State<_TextDialog> createState() => _TextDialogState();
}

class _TextDialogState extends State<_TextDialog> {
  late final TextEditingController _text = TextEditingController(
    text: widget.initial,
  );

  bool get _ready =>
      widget.mustBe == null || _text.text.trim() == widget.mustBe;

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  void _submit() {
    if (_ready) Navigator.of(context).pop(_text.text.trim());
  }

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
            Text(widget.text),
            const SizedBox(height: 12),
            TextField(
              enableIMEPersonalizedLearning: false,
              controller: _text,
              autofocus: true,
              maxLength: widget.maxLength,
              decoration: InputDecoration(labelText: widget.label),
              onChanged: (_) => setState(() {}),
              onSubmitted: (_) => _submit(),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          style: widget.dangerous
              ? FilledButton.styleFrom(backgroundColor: p.danger)
              : null,
          onPressed: _ready ? _submit : null,
          child: Text(widget.action),
        ),
      ],
    );
  }
}

/// Asks for the name and place of a new vault on Android.
Future<({String name, String place})?> askForNewMobileVault(
  BuildContext context, {
  required bool vaultsAnywhere,
}) async {
  final chosen = await showDialog<({String name, String place})>(
    context: context,
    builder: (_) => _NewMobileVaultDialog(vaultsAnywhere: vaultsAnywhere),
  );
  return chosen == null || chosen.name.isEmpty ? null : chosen;
}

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
            enableIMEPersonalizedLearning: false,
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
