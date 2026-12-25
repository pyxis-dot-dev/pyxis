import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/progress_panel.dart';

const String kSyncedVaultHelp =
    'For Syncthing, Dropbox and the like. The vault is many files that never '
    'change, so only what is new gets uploaded, and changes from several '
    'devices can be merged. Whoever can see the folder sees when you saved '
    'and about how much. New and experimental: keep a backup. Older Pyxis '
    'versions and pyxisOS can\'t open it.';

/// Whether a vault for a synced folder is padded.
class HideUsedTile extends StatelessWidget {
  const HideUsedTile({super.key, required this.value, required this.onChanged});

  final bool value;
  final ValueChanged<bool>? onChanged;

  @override
  Widget build(BuildContext context) {
    final onChanged = this.onChanged;
    return CheckboxListTile(
      key: const Key('hide-used'),
      contentPadding: EdgeInsets.zero,
      controlAffinity: ListTileControlAffinity.leading,
      value: value,
      onChanged: onChanged == null ? null : (v) => onChanged(v ?? true),
      title: const Text('Hide how full it is'),
      subtitle: const Text(
        'Adds random data, so the vault\'s size doesn\'t show how much is in '
        'it. It takes up to a third more space, and at least 8 MiB.',
        style: TextStyle(fontSize: 12),
      ),
    );
  }
}

/// Android: the name of a new vault and where to keep it.
class NewVaultPlaceFields extends StatelessWidget {
  const NewVaultPlaceFields({
    super.key,
    required this.name,
    required this.nameLabel,
    required this.nameHint,
    required this.place,
    required this.placeKey,
    required this.vaultsAnywhere,
    required this.onPlaceChanged,
  });

  final TextEditingController name;
  final String nameLabel;
  final String nameHint;

  /// `app`, `default` or `pick`.
  final String place;
  final Key placeKey;
  final bool vaultsAnywhere;
  final ValueChanged<String>? onPlaceChanged;

  @override
  Widget build(BuildContext context) {
    final onPlaceChanged = this.onPlaceChanged;
    return Column(
      children: [
        TextField(
          controller: name,
          decoration: InputDecoration(labelText: nameLabel, hintText: nameHint),
        ),
        const SizedBox(height: 10),
        if (vaultsAnywhere) ...[
          DropdownButtonFormField<String>(
            key: placeKey,
            initialValue: place,
            isExpanded: true,
            decoration: const InputDecoration(labelText: 'Where to keep it'),
            items: [
              for (final (value, label) in const [
                ('default', 'Documents/Pyxis (default)'),
                ('pick', 'Choose folder…'),
                ('app', 'Inside Pyxis (app storage)'),
              ])
                DropdownMenuItem(
                  value: value,
                  child: Text(label, overflow: TextOverflow.ellipsis),
                ),
            ],
            onChanged: onPlaceChanged == null
                ? null
                : (v) {
                    if (v != null) onPlaceChanged(v);
                  },
          ),
          const SizedBox(height: 10),
        ],
      ],
    );
  }
}

/// Copies the open vault into a new one with the other layout.
class ConvertScreen extends StatefulWidget {
  const ConvertScreen({super.key, required this.app, required this.toSynced});

  final PyxisAppController app;

  /// For a synced folder, and not with a single file.
  final bool toSynced;

  @override
  State<ConvertScreen> createState() => _ConvertScreenState();
}

class _ConvertScreenState extends State<ConvertScreen> {
  final TextEditingController _password = TextEditingController();
  final TextEditingController _name = TextEditingController();
  late String _place = _app.platformInfo.vaultsAnywhere ? 'default' : 'app';
  bool _hideUsed = true;
  bool _busy = false;
  PyxisUiError? _error;
  String? _doneAt;

  PyxisAppController get _app => widget.app;
  bool get _isAndroid => _app.platformInfo.platform == 'android';

  @override
  void dispose() {
    _password.clear();
    _password.dispose();
    _name.dispose();
    super.dispose();
  }

  static PyxisUiError _invalid(String message) =>
      PyxisUiError(code: 'invalid-input', message: message);

  Future<String?> _chooseDest() {
    if (!_isAndroid) return _app.backend.pickRecoverDest();
    final name = _name.text.trim();
    if (name.isEmpty) throw _invalid('Enter a name for the new vault.');
    return _app.backend.recoverDestFromName(name, place: _place);
  }

  Future<void> _convert() async {
    setState(() {
      _busy = true;
      _error = null;
      _doneAt = null;
    });
    _app.autoLock.beginHold();
    try {
      if (_password.text.isEmpty) {
        throw _invalid('Enter the password of this vault.');
      }
      final dest = await _chooseDest();
      if (dest == null || dest.isEmpty) return;
      await _app.backend.convertVault(
        dest: dest,
        password: _password.text,
        hideUsed: _hideUsed,
      );
      _password.clear();
      if (mounted) setState(() => _doneAt = dest);
    } catch (e) {
      final error = PyxisUiError.from(e);
      if (error.code != 'cancelled' && mounted) setState(() => _error = error);
    } finally {
      _app.autoLock.endHold();
      _app.clearProgress();
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final doneAt = _doneAt;
    return Scaffold(
      appBar: AppBar(
        title: Text(
          widget.toSynced
              ? 'Copy for a Synced Folder'
              : 'Copy Into a Single-File Vault',
        ),
      ),
      body: ListView(
        padding: const EdgeInsets.all(20),
        children: [
          if (_busy)
            ListenableBuilder(
              listenable: _app,
              builder: (context, _) {
                final progress = _app.progress;
                if (progress == null) return const LinearProgressIndicator();
                return Padding(
                  padding: const EdgeInsets.only(bottom: 14),
                  child: ProgressPanel(
                    progress: progress,
                    onCancel: _app.cancelOperation,
                  ),
                );
              },
            ),
          if (_error != null) ...[
            PyxisErrorBanner(
              error: _error!,
              onDismiss: () => setState(() => _error = null),
            ),
            const SizedBox(height: 14),
          ],
          if (doneAt != null)
            Container(
              key: const Key('convert-done'),
              margin: const EdgeInsets.only(bottom: 14),
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: p.success.withValues(alpha: 0.12),
                border: Border.all(color: p.success.withValues(alpha: 0.45)),
                borderRadius: BorderRadius.circular(8),
              ),
              child: SelectableText(
                'The new vault is at $doneAt. It has everything that is in '
                'this one and opens the same way, but has no recovery key. '
                'This vault is unchanged and still open: check the new one '
                'before you delete it.',
                style: const TextStyle(fontSize: 13),
              ),
            ),
          Text(
            widget.toSynced
                ? 'Copies everything into a new vault made for a synced '
                      'folder. $kSyncedVaultHelp'
                : 'Copies everything into a new vault with a single file of a '
                      'fixed size, which every Pyxis version can open.',
            style: TextStyle(color: p.muted, fontSize: 13),
          ),
          const SizedBox(height: 14),
          if (_isAndroid)
            NewVaultPlaceFields(
              name: _name,
              nameLabel: 'Name of the new vault',
              nameHint: widget.toSynced ? 'Photos (synced)' : 'Photos',
              place: _place,
              placeKey: const Key('convert-place'),
              vaultsAnywhere: _app.platformInfo.vaultsAnywhere,
              onPlaceChanged: _busy
                  ? null
                  : (v) => setState(() => _place = v),
            ),
          TextField(
            key: const Key('convert-password'),
            controller: _password,
            obscureText: true,
            enableSuggestions: false,
            autocorrect: false,
            decoration: const InputDecoration(
              labelText: 'Password of this vault',
            ),
          ),
          if (widget.toSynced)
            HideUsedTile(
              value: _hideUsed,
              onChanged: _busy ? null : (v) => setState(() => _hideUsed = v),
            ),
          const SizedBox(height: 14),
          Align(
            alignment: Alignment.centerLeft,
            child: FilledButton(
              key: const Key('convert-run'),
              onPressed: _busy ? null : () => unawaited(_convert()),
              child: Text(_isAndroid ? 'Copy' : 'Choose an empty folder…'),
            ),
          ),
        ],
      ),
    );
  }
}

/// What to know about a vault that is not completely synced. Null if it is.
String? describeSync(FfiSyncStatus status) {
  final lines = [
    if (status.unread > BigInt.zero)
      '${plural(status.unread.toInt(), 'saved change')} can\'t be read yet.',
    if (status.missing.isNotEmpty)
      'The data of ${plural(status.missing.length, 'file')} is not here yet.',
  ];
  if (lines.isEmpty) return null;
  return 'This vault is not completely synced. ${lines.join(' ')} Wait until '
      'your sync app has finished, then lock the vault and unlock it again.';
}
