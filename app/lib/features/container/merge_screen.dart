import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/progress_panel.dart';

/// What stays of a file that was changed in both copies.
enum _Keep { both, ours, theirs }

/// Takes the changes of another copy of the vault into the open one: choose a
/// copy, see what would happen, decide what cannot be decided alone, merge.
class MergeScreen extends StatefulWidget {
  const MergeScreen({super.key, required this.app});

  final PyxisAppController app;

  @override
  State<MergeScreen> createState() => _MergeScreenState();
}

class _MergeScreenState extends State<MergeScreen> {
  /// Null while they are being looked for.
  List<FfiMergeCopy>? _copies;

  /// The copy being merged. It needs its password first if [_preview] is null.
  FfiMergeCopy? _copy;
  FfiMergePreview? _preview;
  final Map<String, _Keep> _keep = {};
  final Set<String> _delete = {};

  /// What was merged last.
  (FfiMergeCopy, FfiMergePreview)? _done;
  String? _keyfile;
  bool _busy = false;
  PyxisUiError? _error;
  final TextEditingController _password = TextEditingController();

  PyxisAppController get _app => widget.app;

  @override
  void initState() {
    super.initState();
    unawaited(_findCopies());
  }

  @override
  void dispose() {
    _password.clear();
    _password.dispose();
    unawaited(_app.backend.closeMerge());
    super.dispose();
  }

  /// Runs [task] with the progress bar up. The vault does not lock itself
  /// meanwhile, only right after if its time ran out.
  Future<void> _run(Future<void> Function() task) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    _app.autoLock.beginHold();
    try {
      await task();
    } catch (e) {
      final error = PyxisUiError.from(e);
      if (error.code == 'cancelled') return;
      if (mounted) {
        setState(() => _error = error);
      } else if (_app.vaultInfo != null) {
        // A merge goes on when the user leaves this screen.
        _app.setError(error);
      }
    } finally {
      _app.autoLock.endHold();
      _app.clearProgress();
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _findCopies() => _run(() async {
    final copies = await _app.backend.mergeCopies();
    if (mounted) setState(() => _copies = copies);
  });

  Future<void> _pickFolder() async {
    FfiMergeCopy? copy;
    await _run(() async => copy = await _app.backend.pickMergeFolder());
    if (copy != null && mounted) await _choose(copy!);
  }

  Future<void> _choose(FfiMergeCopy copy) async {
    _password.clear();
    setState(() {
      _copy = copy;
      _preview = null;
      _done = null;
      _keyfile = null;
    });
    if (!copy.needsPassword) await _compare();
  }

  Future<void> _compare() async {
    final copy = _copy;
    if (copy == null) return;
    FfiMergePreview? preview;
    await _run(() async {
      preview = await _app.backend.openMerge(
        copy.path,
        password: copy.needsPassword ? _password.text : null,
      );
    });
    if (!mounted) return;
    if (preview == null) {
      // Back to the list, unless it is about the password.
      if (!copy.needsPassword) setState(() => _copy = null);
      return;
    }
    _password.clear();
    setState(() {
      _preview = preview;
      _keep.clear();
      _delete.clear();
    });
    // There is nothing to decide, but the vault has to know that it has seen
    // this copy. What is deleted here later must not come back from it.
    if (_isNothingNew(preview!)) await _merge();
  }

  static bool _isNothingNew(FfiMergePreview preview) =>
      preview.nothingNew && preview.unsure.isEmpty;

  Future<void> _pickKeyfile() => _run(() async {
    final name = await _app.backend.pickMergeKeyfile();
    if (name != null && mounted) setState(() => _keyfile = name);
  });

  Future<void> _back() async {
    _password.clear();
    setState(() {
      _copy = null;
      _preview = null;
      _error = null;
    });
    await _app.backend.closeMerge();
  }

  Future<void> _merge() async {
    final (copy, preview) = (_copy!, _preview!);
    List<String> kept(_Keep choice) => [
      for (final e in _keep.entries)
        if (e.value == choice) e.key,
    ];
    final decision = FfiMergeDecision(
      keepOurs: kept(_Keep.ours),
      keepTheirs: kept(_Keep.theirs),
      delete: _delete.toList(),
    );
    PyxisUiError? growth;
    Future<void> attempt({required bool grow}) => _run(() async {
      try {
        await _app.backend.runMerge(decision, grow: grow);
      } catch (e) {
        final error = PyxisUiError.from(e);
        if (error.code != 'container-needs-growth' || grow) rethrow;
        growth = error;
        return;
      }
      if (!_isNothingNew(preview)) await _app.reloadAfterMerge();
      if (!mounted) return;
      setState(() {
        _done = (copy, preview);
        _copy = null;
        _preview = null;
      });
      // What other devices saved may be merged now, with any copy that had
      // seen it.
      final left = await _app.backend.mergeCopies();
      if (mounted) setState(() => _copies = left);
    });

    await attempt(grow: false);
    if (growth != null && mounted && await _allowGrowth(growth!)) {
      await attempt(grow: true);
    }
  }

  Future<bool> _allowGrowth(PyxisUiError growth) async {
    final yes = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('The vault has to grow'),
        content: Text(growth.message),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            key: const Key('merge-grow'),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Grow and merge'),
          ),
        ],
      ),
    );
    return yes ?? false;
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Merge Another Copy')),
      persistentFooterButtons: _preview == null
          ? null
          : [
              TextButton(
                onPressed: _busy ? null : _back,
                child: const Text('Back'),
              ),
              FilledButton(
                key: const Key('merge-run'),
                onPressed: _busy ? null : _merge,
                child: Text(
                  _preview!.bytes > BigInt.zero
                      ? 'Merge (${formatSize(_preview!.bytes.toInt())})'
                      : 'Merge',
                ),
              ),
            ],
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
          if (_preview != null)
            ..._previewItems(_preview!)
          else if (_copy != null && _copy!.needsPassword)
            _passwordCard(_copy!)
          else
            ..._copyCards(),
        ],
      ),
    );
  }

  Widget _card({required String title, required List<Widget> children}) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 14),
      child: Card(
        margin: EdgeInsets.zero,
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                title,
                style: const TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 8),
              ...children,
            ],
          ),
        ),
      ),
    );
  }

  Widget _note(String text) => Text(
    text,
    style: TextStyle(color: PyxisPalette.of(context).muted, fontSize: 13),
  );

  // ---- Choosing the copy -------------------------------------------------

  static String _nameOf(FfiMergeCopy copy) =>
      copy.isOtherDevice ? 'Changes from another device' : copy.name;

  static String _doneText(FfiMergeCopy copy, FfiMergePreview preview) {
    final nothing = _isNothingNew(preview);
    if (copy.isOtherDevice) {
      return nothing
          ? 'This vault already has everything from the other device.'
          : 'Merged the changes from the other device into this vault.';
    }
    final name = '"${copy.name}"';
    if (!preview.complete) {
      final what = nothing
          ? 'There was nothing new in what could be read of $name.'
          : 'Merged what could be read of $name.';
      return '$what Keep that copy, and merge it again once your sync app has '
          'finished.';
    }
    final what = nothing
        ? 'This vault already has everything from $name.'
        : 'Merged $name into this vault. Pyxis did not change that copy.';
    if (copy.isFolder || preview.tagsLeftOut > BigInt.zero) return what;
    return nothing
        ? '$what You can delete that copy.'
        : '$what Once you have checked your files, you can delete it.';
  }

  List<Widget> _copyCards() {
    final p = PyxisPalette.of(context);
    final done = _done;
    final copies = _copies;
    return [
      if (done != null)
        Container(
          key: const Key('merge-done'),
          width: double.infinity,
          margin: const EdgeInsets.only(bottom: 14),
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: p.success.withValues(alpha: 0.12),
            border: Border.all(color: p.success.withValues(alpha: 0.45)),
            borderRadius: BorderRadius.circular(8),
          ),
          child: Text(
            _doneText(done.$1, done.$2),
            style: TextStyle(color: p.text, fontSize: 13),
          ),
        ),
      _card(
        title: 'Copies of this vault',
        children: [
          _note(
            'If two devices change a synced vault at the same time, the sync '
            'app keeps one version and saves the other one as a "conflict" '
            'copy. In a vault made for a synced folder, both versions are '
            'there. Merging takes the changes of the other one into this '
            'vault. You see what will happen first.',
          ),
          const SizedBox(height: 10),
          if (copies != null && copies.isEmpty)
            const Text('There is no other copy next to this vault.'),
          for (final copy in copies ?? const <FfiMergeCopy>[])
            ListTile(
              contentPadding: EdgeInsets.zero,
              title: Text(_nameOf(copy)),
              subtitle: Text(
                [
                  copy.isOtherDevice
                      ? 'Saved in this folder at the same time'
                      : copy.isFolder
                      ? 'Vault folder'
                      : 'Conflict copy',
                  if (copy.modified != null)
                    'last saved ${formatDateTime(copy.modified!)}',
                ].join(' · '),
              ),
              trailing: OutlinedButton(
                onPressed: _busy ? null : () => _choose(copy),
                child: Text(
                  'Compare…',
                  semanticsLabel: 'Compare ${_nameOf(copy)}',
                ),
              ),
            ),
          if (_app.platformInfo.folderPicker) ...[
            const SizedBox(height: 10),
            OutlinedButton(
              key: const Key('merge-pick'),
              onPressed: _busy ? null : _pickFolder,
              child: const Text('Choose another vault folder…'),
            ),
          ],
        ],
      ),
    ];
  }

  Widget _passwordCard(FfiMergeCopy copy) {
    return _card(
      title: 'Unlock "${copy.name}"',
      children: [
        _note(
          'This folder has its own password. If it is an old copy of this '
          'vault, enter the password it had then.',
        ),
        const SizedBox(height: 12),
        TextField(
          enableIMEPersonalizedLearning: false,
          key: const Key('merge-password'),
          controller: _password,
          obscureText: true,
          autofocus: true,
          enableSuggestions: false,
          autocorrect: false,
          decoration: const InputDecoration(labelText: 'Password'),
          onSubmitted: _busy ? null : (_) => _compare(),
        ),
        if (copy.needsKeyfile) ...[
          const SizedBox(height: 10),
          OutlinedButton(
            onPressed: _busy ? null : _pickKeyfile,
            child: Text(_keyfile ?? 'Choose its keyfile…'),
          ),
        ],
        const SizedBox(height: 14),
        Wrap(
          spacing: 10,
          runSpacing: 10,
          children: [
            FilledButton(
              onPressed: _busy ? null : _compare,
              child: const Text('Compare…'),
            ),
            TextButton(
              onPressed: _busy ? null : _back,
              child: const Text('Back'),
            ),
          ],
        ),
      ],
    );
  }

  // ---- What would happen -------------------------------------------------

  /// One by one, and not in one card: a list builds only what is on the
  /// screen, and there can be thousands.
  List<Widget> _previewItems(FfiMergePreview preview) {
    final p = PyxisPalette.of(context);
    final renamed = [for (final r in preview.renamed) '${r.from} → ${r.to}'];
    final changes = [
      for (final (title, names) in [
        ('New', preview.added),
        ('Newer version', preview.updated),
        ('Deleted, because they were deleted there', preview.deleted),
        ('Renamed or moved', renamed),
      ])
        if (names.isNotEmpty) _Names(title, names),
      if (preview.inTrash > BigInt.zero)
        Text('Changes in the trash: ${plural(preview.inTrash.toInt(), 'item')}'),
      if (preview.retagged > BigInt.zero)
        Text('Tags changed on ${plural(preview.retagged.toInt(), 'item')}'),
      if (preview.skipped > BigInt.zero)
        Text(
          'Already in this vault: '
          '${plural(preview.skipped.toInt(), 'file')}',
        ),
      if (preview.tagsLeftOut > BigInt.zero)
        Text(
          '${plural(preview.tagsLeftOut.toInt(), 'tag')} will be left out, '
          'because the vault cannot hold more.',
          style: TextStyle(color: p.warning),
        ),
    ];
    return [
      if (!preview.complete)
        Padding(
          padding: const EdgeInsets.only(bottom: 14),
          child: Text(
            'This copy could not be read in full, perhaps because it is not '
            'completely synced yet. Its last change may be missing. Keep it '
            'and merge it again later.',
            style: TextStyle(color: p.warning, fontSize: 13),
          ),
        ),
      if (changes.isNotEmpty)
        _card(
          title: 'What will change here',
          children: [
            if (!preview.sameVault)
              _note(
                'This is another vault, so its files are only added. Nothing '
                'is deleted here.',
              ),
            ...changes,
          ],
        ),
      if (preview.conflicts.isNotEmpty) ..._conflictItems(preview.conflicts),
      if (preview.unsure.isNotEmpty) ..._unsureItems(preview.unsure),
    ];
  }

  Widget _heading(String title, String note) => Padding(
    padding: const EdgeInsets.only(top: 6, bottom: 8),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          title,
          style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
        ),
        const SizedBox(height: 4),
        _note(note),
      ],
    ),
  );

  List<Widget> _conflictItems(List<FfiMergeConflict> conflicts) {
    String describe(FfiMergeSide side) => [
      formatSize(side.size.toInt()),
      if (side.savedAt != null) formatDateTime(side.savedAt!),
    ].join(', ');
    return [
      _heading(
        'Changed in both copies (${formatCount(conflicts.length)})',
        'Keep both to look at them later: they end up next to each other. '
            'If you keep only one, the other one is gone.',
      ),
      for (final c in conflicts)
        KeyedSubtree(
          key: Key('merge-conflict-${c.id}'),
          child: _card(
            // The other one got a name that says "conflict".
            title: c.ours.name.length <= c.theirs.name.length
                ? c.ours.name
                : c.theirs.name,
            children: [
              RadioGroup<_Keep>(
                groupValue: _keep[c.id] ?? _Keep.both,
                onChanged: (choice) =>
                    setState(() => _keep[c.id] = choice ?? _Keep.both),
                child: Column(
                  children: [
                    for (final (choice, label) in [
                      (_Keep.both, 'Keep both'),
                      (
                        _Keep.ours,
                        'Only this vault\'s version (${describe(c.ours)})',
                      ),
                      (
                        _Keep.theirs,
                        'Only the other version (${describe(c.theirs)})',
                      ),
                    ])
                      RadioListTile<_Keep>(
                        value: choice,
                        enabled: !_busy,
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        title: Text(label),
                      ),
                  ],
                ),
              ),
            ],
          ),
        ),
    ];
  }

  List<Widget> _unsureItems(List<FfiMergeUnsure> unsure) {
    final all = _delete.length == unsure.length;
    return [
      _heading(
        'Missing in one copy (${formatCount(unsure.length)})',
        'Pyxis can\'t tell whether these files were deleted or never arrived, '
            'because an older version saved one of the copies. They are kept. '
            'Tick the ones you want to delete.',
      ),
      if (unsure.length > 1)
        Align(
          alignment: Alignment.centerLeft,
          child: TextButton(
            key: const Key('merge-unsure-all'),
            onPressed: _busy
                ? null
                : () => setState(
                    () => all
                        ? _delete.clear()
                        : _delete.addAll([for (final file in unsure) file.id]),
                  ),
            child: Text(all ? 'Untick all' : 'Tick all'),
          ),
        ),
      for (final file in unsure)
        CheckboxListTile(
          key: Key('merge-unsure-${file.id}'),
          value: _delete.contains(file.id),
          onChanged: _busy
              ? null
              : (tick) => setState(
                  () => (tick ?? false)
                      ? _delete.add(file.id)
                      : _delete.remove(file.id),
                ),
          dense: true,
          contentPadding: EdgeInsets.zero,
          controlAffinity: ListTileControlAffinity.leading,
          title: Text(file.name),
          subtitle: Text(
            '${formatSize(file.size.toInt())} · only in '
            '${file.isOurs ? 'this vault' : 'the other copy'}',
          ),
        ),
    ];
  }
}

/// A heading and the first of [names].
class _Names extends StatelessWidget {
  const _Names(this.title, this.names);

  static const _shown = 100;

  final String title;
  final List<String> names;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            '$title (${formatCount(names.length)})',
            style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 13),
          ),
          for (final name in names.take(_shown))
            Text(name, style: const TextStyle(fontSize: 13)),
          if (names.length > _shown)
            Text(
              '… and ${formatCount(names.length - _shown)} more',
              style: TextStyle(color: p.muted, fontSize: 13),
            ),
        ],
      ),
    );
  }
}
