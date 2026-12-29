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
        'it. It takes up to a third more space, and at least 8 MiB (32 MiB for '
        'a very large vault).',
        style: TextStyle(fontSize: 12),
      ),
    );
  }
}

/// Whether a vault for a synced folder can have 4 TiB instead of 1.
class LargeVaultTile extends StatelessWidget {
  const LargeVaultTile({super.key, required this.value, required this.onChanged});

  final bool value;
  final ValueChanged<bool>? onChanged;

  @override
  Widget build(BuildContext context) {
    final onChanged = this.onChanged;
    return CheckboxListTile(
      key: const Key('large-vault'),
      contentPadding: EdgeInsets.zero,
      controlAffinity: ListTileControlAffinity.leading,
      value: value,
      onChanged: onChanged == null ? null : (v) => onChanged(v ?? false),
      title: const Text('For more than 1 TiB'),
      subtitle: const Text(
        'It can grow to 4 TiB. Best for videos and other big files: every save '
        'uploads at least 4 MiB instead of 1, and even a tiny file takes up '
        '256 KiB. A full one needs up to 1 GB of memory, which is too much for '
        'many phones. You can only change this by copying into a new vault.',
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
    this.canBeRemote = false,
  });

  final TextEditingController name;
  final String nameLabel;
  final String nameHint;

  /// `app`, `default` or `pick`.
  final String place;
  final Key placeKey;
  final bool vaultsAnywhere;
  final ValueChanged<String>? onPlaceChanged;

  /// The folder can also be in another app, such as one for a server.
  final bool canBeRemote;

  @override
  Widget build(BuildContext context) {
    final onPlaceChanged = this.onPlaceChanged;
    return Column(
      children: [
        TextField(
          enableIMEPersonalizedLearning: false,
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
              for (final (value, label) in [
                ('default', 'Documents/Pyxis (default)'),
                (
                  'pick',
                  canBeRemote ? 'Choose folder, or a server…' : 'Choose folder…',
                ),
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
          if (canBeRemote && place == 'pick')
            Padding(
              padding: const EdgeInsets.only(top: 6),
              child: Text(
                'To put it on a server, choose a folder of an app that '
                'connects there, such as SFTP-SAF. The copy goes straight to '
                'the server and takes no space on this phone. Use Wi-Fi: '
                'everything is uploaded, and downloaded once to check it. '
                'Pyxis makes a new folder for the vault in the one you choose.',
                style: TextStyle(
                  color: PyxisPalette.of(context).muted,
                  fontSize: 12,
                ),
              ),
            ),
          const SizedBox(height: 10),
        ],
      ],
    );
  }
}

/// Copies the open vault into a new one, which gets a new master key.
class ConvertScreen extends StatefulWidget {
  const ConvertScreen({
    super.key,
    required this.app,
    required this.toSynced,
    this.from,
  });

  final PyxisAppController app;

  /// For a synced folder, and not with a single file.
  final bool toSynced;

  /// About the open vault, if it is one for a synced folder.
  final FfiSyncedDetails? from;

  /// The copy is of the same kind, only with a new master key.
  bool get isForNewKey => toSynced && from != null;

  String get title {
    if (isForNewKey) return 'Copy With a New Master Key';
    return toSynced ? 'Copy for a Synced Folder' : 'Copy Into a Single-File Vault';
  }

  String get help {
    if (isForNewKey) {
      return 'Copies everything into a new vault for a synced folder, with a '
          'new master key. An old copy of this vault\'s header and an old '
          'password can\'t open the new one. Delete this vault afterwards, on '
          'your other devices too.';
    }
    return toSynced
        ? 'Copies everything into a new vault made for a synced folder. '
              '$kSyncedVaultHelp'
        : 'Copies everything into a new vault with a single file of a fixed '
              'size, which every Pyxis version can open.';
  }

  @override
  State<ConvertScreen> createState() => _ConvertScreenState();
}

class _ConvertScreenState extends State<ConvertScreen> {
  final TextEditingController _password = TextEditingController();
  final TextEditingController _name = TextEditingController();
  final ScrollController _scroll = ScrollController();
  late String _place = _app.platformInfo.vaultsAnywhere ? 'default' : 'app';
  late bool _hideUsed = widget.from?.hideUsed ?? true;
  late bool _large = widget.from?.large ?? false;
  bool _busy = false;
  PyxisUiError? _error;
  String? _doneAt;

  /// It is there in another app.
  bool _isRemote = false;

  PyxisAppController get _app => widget.app;
  bool get _isAndroid => _app.platformInfo.platform == 'android';

  @override
  void dispose() {
    _password.clear();
    _password.dispose();
    _name.dispose();
    _scroll.dispose();
    super.dispose();
  }

  /// The progress and the result are at the top, and the button is not.
  void _showTop() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_scroll.hasClients) _scroll.jumpTo(0);
    });
  }

  static PyxisUiError _invalid(String message) =>
      PyxisUiError(code: 'invalid-input', message: message);

  Future<FfiCopyDest?> _chooseDest() async {
    if (!_isAndroid) {
      final path = await _app.backend.pickRecoverDest();
      return path == null ? null : FfiCopyDest(path: path);
    }
    final name = _name.text.trim();
    if (name.isEmpty) throw _invalid('Enter a name for the new vault.');
    return _app.backend.copyDestFromName(
      name,
      place: _place,
      toSynced: widget.toSynced,
    );
  }

  Future<void> _convert() async {
    FocusScope.of(context).unfocus();
    setState(() {
      _busy = true;
      _error = null;
      _doneAt = null;
    });
    _showTop();
    _app.autoLock.beginHold();
    try {
      if (_password.text.isEmpty) {
        throw _invalid('Enter the password of this vault.');
      }
      final name = _name.text.trim();
      final dest = await _chooseDest();
      if (dest == null || dest.path.isEmpty) return;
      await _app.backend.convertVault(
        dest: dest.path,
        password: _password.text,
        toSynced: widget.toSynced,
        hideUsed: _hideUsed,
        large: _large,
      );
      if (!mounted) return;
      _password.clear();
      final folder = dest.remoteFolder;
      setState(() {
        _isRemote = folder != null;
        _doneAt = folder == null ? dest.path : '"$name" in the folder "$folder"';
      });
    } catch (e) {
      final error = PyxisUiError.from(e);
      if (error.code != 'cancelled' && mounted) setState(() => _error = error);
    } finally {
      _app.autoLock.endHold();
      _app.clearProgress();
      if (mounted) {
        setState(() => _busy = false);
        if (_error != null || _doneAt != null) _showTop();
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final doneAt = _doneAt;
    final screen = Scaffold(
      appBar: AppBar(title: Text(widget.title)),
      body: ListView(
        controller: _scroll,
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
          if (_busy && _isAndroid)
            Padding(
              padding: const EdgeInsets.only(bottom: 14),
              child: Text(
                'Stay in Pyxis until the copy is done. If you leave the app or '
                'turn the screen off, the vault locks and the copy stops.',
                style: TextStyle(color: p.warning, fontSize: 13),
              ),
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
                'this one and opens the same way, but has a new master key '
                'and no recovery key. This vault is unchanged and still open: '
                'check the new one before you delete it.'
                '${_isRemote ? '\n\nTo open the new one, lock this vault and '
                          'choose it in the list of vaults. This phone can show '
                          'what is in it. To change it, open it on a '
                          'computer.' : ''}',
                style: const TextStyle(fontSize: 13),
              ),
            ),
          Text(widget.help, style: TextStyle(color: p.muted, fontSize: 13)),
          const SizedBox(height: 14),
          if (_isAndroid)
            NewVaultPlaceFields(
              name: _name,
              nameLabel: 'Name of the new vault',
              nameHint: widget.toSynced ? 'Photos (synced)' : 'Photos',
              place: _place,
              placeKey: const Key('convert-place'),
              vaultsAnywhere: _app.platformInfo.vaultsAnywhere,
              canBeRemote: widget.toSynced,
              onPlaceChanged: _busy
                  ? null
                  : (v) => setState(() => _place = v),
            ),
          TextField(
            enableIMEPersonalizedLearning: false,
            key: const Key('convert-password'),
            controller: _password,
            obscureText: true,
            enableSuggestions: false,
            autocorrect: false,
            decoration: const InputDecoration(
              labelText: 'Password of this vault',
            ),
          ),
          if (widget.toSynced) ...[
            HideUsedTile(
              value: _hideUsed,
              onChanged: _busy ? null : (v) => setState(() => _hideUsed = v),
            ),
            LargeVaultTile(
              value: _large,
              onChanged: _busy ? null : (v) => setState(() => _large = v),
            ),
          ],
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
    // Whether it worked is only shown here. It can be cancelled.
    return PopScope(canPop: !_busy, child: screen);
  }
}

/// What to know about a vault that is not completely synced. Null if it is.
/// With [remote] another app has the vault, and nothing is synced to here.
String? describeSync(FfiSyncStatus status, {bool remote = false}) {
  final lines = [
    if (status.unread > BigInt.zero)
      '${plural(status.unread.toInt(), 'saved change')} can\'t be read yet.',
    if (status.missing.isNotEmpty)
      'The data of ${plural(status.missing.length, 'file')} is not '
          '${remote ? 'there' : 'here'} yet.',
  ];
  if (lines.isEmpty) return null;
  if (remote) {
    return 'Not everything in this vault has been uploaded. ${lines.join(' ')} '
        'Look for changes again later.';
  }
  return 'This vault is not completely synced. ${lines.join(' ')} Wait until '
      'your sync app has finished, then lock the vault and unlock it again.';
}

/// Which files are in the vault twice, because two devices had changed them.
/// Null if there are none.
String? describeBothKept(List<String> names) {
  const shown = 4;
  if (names.isEmpty) return null;
  final more = names.length - shown;
  return 'Two devices had changed the same file, so both versions were kept: '
      '${names.take(shown).join(', ')}'
      '${more > 0 ? ' and $more more' : ''}. '
      'Delete the ones you don\'t need.';
}

/// What the old vault has that the recovered one has not, besides files that
/// are lost.
List<String> notRecovered(FfiSalvageView report) {
  final sync = report.syncStatus;
  return [
    if (sync != null && sync.others > BigInt.zero)
      'The new vault does not have what other devices saved at the same time. '
          'Merge those changes into this vault and recover it again, or merge '
          'this vault into the new one, before you delete it.',
    if (sync != null && sync.unread > BigInt.zero)
      '${plural(sync.unread.toInt(), 'saved change')} could not be read and '
          'can\'t be in the new vault. They may still be on their way: do not '
          'delete this vault yet.',
    if (report.droppedKeyfile)
      'The new vault opens with the password alone, without the keyfile. You '
          'can turn the keyfile on again in its settings.',
  ];
}
