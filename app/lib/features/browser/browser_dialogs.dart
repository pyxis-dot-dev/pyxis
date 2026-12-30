import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/kdf_text.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_tree.dart';

/// Prompts for a new folder name and creates it inside the current folder.
Future<void> showNewFolderDialog(
  BuildContext context,
  BrowserController browser,
) async {
  final ctrl = TextEditingController();
  final ok = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: const Text('New folder'),
      content: TextField(
        enableIMEPersonalizedLearning: false,
        controller: ctrl,
        autofocus: true,
        decoration: const InputDecoration(
          labelText: 'Folder name',
          hintText: 'Trip',
        ),
        onSubmitted: (_) => Navigator.of(ctx).pop(true),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () => Navigator.of(ctx).pop(true),
          child: const Text('Create'),
        ),
      ],
    ),
  );
  if (ok == true) {
    await browser.createFolder(ctrl.text);
  }
  ctrl.dispose();
}

/// Prompts for a new text or Markdown note name and creates it inside the
/// current folder. Returns the created [FfiEntryInfo] so the caller can open
/// it immediately in the text editor.
Future<FfiEntryInfo?> showNewTextNoteDialog(
  BuildContext context,
  BrowserController browser,
) async {
  final fileName = await showDialog<String>(
    context: context,
    builder: (_) => const _NewTextNoteDialog(),
  );
  if (fileName == null || fileName.isEmpty) return null;
  return browser.createTextNote(fileName);
}

/// Known text-file extensions matching `crates/pyxis-service/src/media.rs`
/// plus common plain-text/markup extensions.
const Set<String> kKnownTextExtensions = {
  'txt', 'md', 'markdown', 'json', 'yaml', 'yml', 'toml', 'csv', 'tsv',
  'log', 'ini', 'cfg', 'conf', 'env', 'xml', 'html', 'htm', 'css', 'js',
  'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'rs', 'py', 'dart', 'go', 'java',
  'kt', 'c', 'h', 'cpp', 'hpp', 'cc', 'sh', 'bash', 'zsh', 'sql',
  'properties', 'rtf', 'tex', 'org', 'rst', 'gitignore',
};

/// Resolves the filename for a new text note: preserves [rawName] as-is only
/// when it ends with a recognized text extension; otherwise appends
/// [defaultExt] (so `"Meeting v1.2"` becomes `"Meeting v1.2.md"`).
String resolveNewTextNoteName(String rawName, String defaultExt) {
  final trimmed = rawName.trim();
  if (trimmed.isEmpty) return '';
  final dot = trimmed.lastIndexOf('.');
  if (dot > 0 && dot < trimmed.length - 1) {
    final ext = trimmed.substring(dot + 1).toLowerCase();
    if (kKnownTextExtensions.contains(ext)) {
      return trimmed;
    }
  }
  return '$trimmed$defaultExt';
}

/// Returns the initial [TextSelection] for renaming [name]: selects the stem
/// up to the last `.` for files, or the full name for folders and dot-only
/// names.
TextSelection renameSelectionFor(String name, {required bool isFolder}) {
  if (isFolder || name.isEmpty) {
    return TextSelection(baseOffset: 0, extentOffset: name.length);
  }
  final dot = name.lastIndexOf('.');
  final stemEnd = (dot > 0 && dot < name.length - 1) ? dot : name.length;
  return TextSelection(baseOffset: 0, extentOffset: stemEnd);
}

class _NewTextNoteDialog extends StatefulWidget {
  const _NewTextNoteDialog();

  @override
  State<_NewTextNoteDialog> createState() => _NewTextNoteDialogState();
}

class _NewTextNoteDialogState extends State<_NewTextNoteDialog> {
  final TextEditingController _ctrl = TextEditingController();
  String _defaultExt = '.md';

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  void _submit() {
    final resolved = resolveNewTextNoteName(_ctrl.text, _defaultExt);
    if (resolved.isEmpty) {
      Navigator.of(context).pop();
      return;
    }
    Navigator.of(context).pop(resolved);
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final preview = resolveNewTextNoteName(_ctrl.text, _defaultExt);
    return AlertDialog(
      title: const Text('New text note'),
      content: SizedBox(
        width: 360,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            TextField(
              enableIMEPersonalizedLearning: false,
              controller: _ctrl,
              autofocus: true,
              decoration: InputDecoration(
                labelText: 'File name',
                hintText: 'notes$_defaultExt',
              ),
              onChanged: (_) => setState(() {}),
              onSubmitted: (_) => _submit(),
            ),
            if (preview.isNotEmpty) ...[
              const SizedBox(height: 6),
              Text(
                'Will save as: $preview',
                style: TextStyle(fontSize: 12, color: p.muted),
              ),
            ],
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(
                  'Default format:',
                  style: TextStyle(
                    fontSize: 12,
                    color: p.muted,
                  ),
                ),
                ChoiceChip(
                  label: const Text('Markdown (.md)'),
                  selected: _defaultExt == '.md',
                  onSelected: (_) => setState(() => _defaultExt = '.md'),
                ),
                ChoiceChip(
                  label: const Text('Plain (.txt)'),
                  selected: _defaultExt == '.txt',
                  onSelected: (_) => setState(() => _defaultExt = '.txt'),
                ),
              ],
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
          onPressed: _submit,
          child: const Text('Create'),
        ),
      ],
    );
  }
}

/// Prompts for a new name and runs `fm_check` + `fm_apply` (handling conflicts).
Future<void> showRenameDialog(
  BuildContext context,
  BrowserController browser,
  BrowserItem item,
) async {
  final ctrl = TextEditingController(text: item.name)
    ..selection = renameSelectionFor(item.name, isFolder: item.isFolder);
  final ok = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: const Text('Rename'),
      content: TextField(
        enableIMEPersonalizedLearning: false,
        controller: ctrl,
        autofocus: true,
        decoration: const InputDecoration(labelText: 'New name'),
        onSubmitted: (_) => Navigator.of(ctx).pop(true),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () => Navigator.of(ctx).pop(true),
          child: const Text('Rename'),
        ),
      ],
    ),
  );
  final newName = ctrl.text.trim();
  ctrl.dispose();
  if (ok != true || newName.isEmpty || newName == item.name) return;

  final request = FfiOpRequest(
    op: FfiOpKind.rename,
    items: [item.toItemRef()],
    newName: newName,
  );
  if (!context.mounted) return;
  await _runCheckedFileOp(context, browser, request);
}

/// Prompts for a destination folder and moves or copies the current selection.
Future<void> showMoveOrCopyDialog(
  BuildContext context,
  BrowserController browser, {
  required FfiOpKind op,
}) async {
  final refs = browser.selectedItemRefs();
  if (refs.isEmpty) return;

  final folderPaths = <String>[''];
  void collect(FolderNode node) {
    for (final child in node.children) {
      folderPaths.add(child.path);
      collect(child);
    }
  }

  collect(browser.folderTree);

  var dest = browser.currentFolder;
  final titleText = op == FfiOpKind.move ? 'Move to folder' : 'Copy to folder';
  final confirmText = op == FfiOpKind.move ? 'Move here' : 'Copy here';

  final bool? ok;
  if (PyxisBreakpoints.isMobile(context)) {
    ok = await showModalBottomSheet<bool>(
      context: context,
      isScrollControlled: true,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setSheetState) => SafeArea(
          child: Padding(
            padding: const EdgeInsets.fromLTRB(16, 4, 16, 16),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  titleText,
                  style: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 10),
                ConstrainedBox(
                  constraints: const BoxConstraints(maxHeight: 300),
                  child: ListView.builder(
                    shrinkWrap: true,
                    itemCount: folderPaths.length,
                    itemBuilder: (_, idx) {
                      final path = folderPaths[idx];
                      final selected = path == dest;
                      return ListTile(
                        dense: true,
                        selected: selected,
                        leading: const PyxisIcon('folder', size: 16),
                        title: Text(path.isEmpty ? 'Vault (top level)' : path),
                        onTap: () => setSheetState(() => dest = path),
                      );
                    },
                  ),
                ),
                const SizedBox(height: 12),
                Row(
                  mainAxisAlignment: MainAxisAlignment.end,
                  children: [
                    TextButton(
                      onPressed: () => Navigator.of(ctx).pop(false),
                      child: const Text('Cancel'),
                    ),
                    const SizedBox(width: 8),
                    FilledButton(
                      onPressed: () => Navigator.of(ctx).pop(true),
                      child: Text(confirmText),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  } else {
    ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          title: Text(titleText),
          content: SizedBox(
            width: 360,
            height: 280,
            child: ListView.builder(
              itemCount: folderPaths.length,
              itemBuilder: (_, idx) {
                final path = folderPaths[idx];
                final selected = path == dest;
                return ListTile(
                  dense: true,
                  selected: selected,
                  leading: const PyxisIcon('folder', size: 16),
                  title: Text(path.isEmpty ? 'Vault (top level)' : path),
                  onTap: () => setDialogState(() => dest = path),
                );
              },
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(true),
              child: Text(confirmText),
            ),
          ],
        ),
      ),
    );
  }
  if (ok != true || !context.mounted) return;

  final request = FfiOpRequest(op: op, items: refs, dest: dest);
  await _runCheckedFileOp(context, browser, request);
}

Future<void> _runCheckedFileOp(
  BuildContext context,
  BrowserController browser,
  FfiOpRequest request,
) async {
  final check = await browser.checkFileOp(request);
  if (check == null || !context.mounted) return;

  Map<String, String>? decisions;
  if (check.conflicts.isNotEmpty || check.caseTwins.isNotEmpty) {
    decisions = await showDialog<Map<String, String>>(
      context: context,
      builder: (ctx) {
        final chosen = <String, String>{
          for (final c in check.conflicts) c.from: 'keepBoth',
        };
        return StatefulBuilder(
          builder: (ctx, setDialogState) => AlertDialog(
            title: const Text('Resolve name conflicts'),
            content: SizedBox(
              width: 440,
              child: SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    if (check.caseTwins.isNotEmpty) ...[
                      Text(
                        'Warning: ${check.caseTwins.length} name(s) differ only in upper/lower case.',
                        style: TextStyle(
                          color: PyxisPalette.of(ctx).warning,
                          fontSize: 13,
                        ),
                      ),
                      const SizedBox(height: 10),
                    ],
                    for (final c in check.conflicts) ...[
                      Text(
                        '${c.from} → ${c.target} (${c.kind})',
                        style: const TextStyle(fontWeight: FontWeight.w500, fontSize: 13),
                      ),
                      const SizedBox(height: 6),
                      SegmentedButton<String>(
                        segments: [
                          const ButtonSegment(value: 'keepBoth', label: Text('Keep both')),
                          if (c.canReplace)
                            const ButtonSegment(value: 'replace', label: Text('Replace')),
                          const ButtonSegment(value: 'skip', label: Text('Skip')),
                        ],
                        selected: {chosen[c.from]!},
                        onSelectionChanged: (s) =>
                            setDialogState(() => chosen[c.from] = s.first),
                      ),
                      const SizedBox(height: 12),
                    ],
                  ],
                ),
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.of(ctx).pop(),
                child: const Text('Cancel'),
              ),
              FilledButton(
                onPressed: () => Navigator.of(ctx).pop(chosen),
                child: const Text('Continue'),
              ),
            ],
          ),
        );
      },
    );
    if (decisions == null) return;
  }

  await browser.applyFileOp(request, decisions: decisions);
}

/// Confirms deleting the selected entries/folders.
/// Moves the selection to the trash. Asks first if it is to be deleted for
/// good: with [forGood], or if the trash is switched off in the settings.
Future<void> deleteSelection(
  BuildContext context,
  BrowserController browser, {
  bool forGood = false,
}) async {
  final n = browser.selectionCount;
  if (n == 0) return;
  if (!forGood && !browser.app.settings.deleteForGood) {
    return browser.deleteSelected(forGood: false);
  }
  final ok = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: const Text('Delete from vault?'),
      content: Text(
        'Permanently delete ${plural(n, 'selected item')} from the encrypted vault? This cannot be undone.',
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          style: FilledButton.styleFrom(
            backgroundColor: PyxisPalette.of(ctx).danger,
          ),
          onPressed: () => Navigator.of(ctx).pop(true),
          child: const Text('Delete'),
        ),
      ],
    ),
  );
  if (ok == true) {
    await browser.deleteSelected(forGood: true);
  }
}

/// Tag management dialog for viewing/removing existing tags on the selection
/// and adding new or suggested tags.
Future<void> showAddTagDialog(
  BuildContext context,
  BrowserController browser,
) async {
  await showDialog<void>(
    context: context,
    builder: (_) => _ManageTagsDialog(browser: browser),
  );
}

class _ManageTagsDialog extends StatefulWidget {
  const _ManageTagsDialog({required this.browser});

  final BrowserController browser;

  @override
  State<_ManageTagsDialog> createState() => _ManageTagsDialogState();
}

class _ManageTagsDialogState extends State<_ManageTagsDialog> {
  final TextEditingController _ctrl = TextEditingController();
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    widget.browser.addListener(_onChanged);
    widget.browser.app.addListener(_onChanged);
  }

  @override
  void dispose() {
    widget.browser.removeListener(_onChanged);
    widget.browser.app.removeListener(_onChanged);
    _ctrl.dispose();
    super.dispose();
  }

  void _onChanged() {
    if (mounted) setState(() {});
  }

  List<String> _presentTags() {
    final tags = <String>{};
    final entries = widget.browser.entryList.entries;
    for (final key in widget.browser.selectedKeys) {
      if (key.startsWith('e:')) {
        final id = key.substring(2);
        final idx = entries.indexWhere((e) => e.id == id);
        if (idx >= 0) tags.addAll(entries[idx].tags);
      } else if (key.startsWith('f:')) {
        final prefix = '${key.substring(2)}/';
        for (final e in entries) {
          if (e.name.startsWith(prefix)) {
            tags.addAll(e.tags);
          }
        }
      }
    }
    return tags.toList()..sort(naturalCompare);
  }

  Future<void> _removeTag(String tag) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await widget.browser.removeTagFromSelection(tag);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _submitAdd() async {
    if (_busy) return;
    final tag = _ctrl.text.trim();
    if (tag.isEmpty) {
      Navigator.of(context).pop();
      return;
    }
    setState(() => _busy = true);
    try {
      await widget.browser.addTagToSelection(tag);
      if (mounted) Navigator.of(context).pop();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final presentTags = _presentTags();
    final presentLower = presentTags.map((t) => t.toLowerCase()).toSet();
    final suggestions = widget.browser.entryList.tags
        .where((t) => !presentLower.contains(t.name.toLowerCase()))
        .take(12)
        .toList();

    return AlertDialog(
      title: const Text('Manage tags'),
      content: SizedBox(
        width: 380,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (presentTags.isNotEmpty) ...[
                Text(
                  'Current tags on selection',
                  style: TextStyle(fontSize: 12, color: p.muted),
                ),
                const SizedBox(height: 6),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    for (final tag in presentTags)
                      InputChip(
                        label: Text(tag),
                        onDeleted: _busy ? null : () => _removeTag(tag),
                        deleteButtonTooltipMessage: 'Remove tag "$tag"',
                      ),
                  ],
                ),
                const SizedBox(height: 14),
              ],
              TextField(
                enableIMEPersonalizedLearning: false,
                controller: _ctrl,
                autofocus: true,
                enabled: !_busy,
                decoration: const InputDecoration(
                  labelText: 'Tag name',
                  hintText: 'Vacation',
                ),
                onSubmitted: (_) => _submitAdd(),
              ),
              if (suggestions.isNotEmpty) ...[
                const SizedBox(height: 12),
                Text(
                  'Suggested tags',
                  style: TextStyle(fontSize: 12, color: p.muted),
                ),
                const SizedBox(height: 6),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    for (final t in suggestions)
                      ActionChip(
                        label: Text(t.name),
                        onPressed: _busy
                            ? null
                            : () {
                                _ctrl.text = t.name;
                                _ctrl.selection = TextSelection.collapsed(
                                  offset: t.name.length,
                                );
                              },
                      ),
                  ],
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _busy ? null : () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: _busy ? null : _submitAdd,
          child: const Text('Add tag'),
        ),
      ],
    );
  }
}

enum _GrowChoice { emptyTrash, grow }

/// Handles `pendingGrow` and `pending` (wipe / plain-delete) prompts returned
/// by Rust after an import command.
Future<void> handlePendingImportResult(
  BuildContext context,
  BrowserController browser,
  FfiAddResult? initial,
) async {
  var current = initial;
  while (current != null && context.mounted) {
    if (current.pendingGrow != null) {
      final grow = current.pendingGrow!;
      final List<FfiTrashItem> inTrash;
      try {
        inTrash = await browser.app.backend.trashList();
      } catch (e) {
        browser.app.backend.discardImport(grow.token);
        browser.app.setError(e);
        return;
      }
      if (!context.mounted) return;
      final trashBytes = inTrash.fold(BigInt.zero, (sum, i) => sum + i.size);
      final choice = await showDialog<_GrowChoice>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('Grow vault container?'),
          content: Text(
            'This import needs more reserved space.\n\n'
            'Current size: ${formatSize(grow.currentBytes.toInt())}\n'
            'New size: ${formatSize(grow.proposedBytes.toInt())} '
            '(+${formatSize(grow.extraBytes.toInt())})'
            '${grow.availableBytes != null ? '\nFree space: ${formatSize(grow.availableBytes!.toInt())}' : ''}'
            '${inTrash.isEmpty ? '' : '\n\nThe trash holds ${formatSize(trashBytes.toInt())}. To empty it deletes these files for good.'}',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('Cancel'),
            ),
            if (inTrash.isNotEmpty)
              TextButton(
                onPressed: () => Navigator.of(ctx).pop(_GrowChoice.emptyTrash),
                child: const Text('Empty trash & import'),
              ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(_GrowChoice.grow),
              child: const Text('Grow & import'),
            ),
          ],
        ),
      );
      if (choice != null) {
        current = await browser.confirmPendingGrow(
          grow.token,
          emptyTrash: choice == _GrowChoice.emptyTrash,
        );
      } else {
        browser.app.backend.discardImport(grow.token);
        return;
      }
      continue;
    }

    if (current.pending != null) {
      final pending = current.pending!;
      final isPlainDelete = pending.mode == 'delete';
      final ok = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(
            isPlainDelete
                ? 'Delete originals after import? (plain delete)'
                : 'Delete originals after import?',
          ),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                isPlainDelete
                    ? plainDeleteQuestion(pending)
                    : wipeQuestion(pending),
              ),
              if (!isPlainDelete) ...[
                const SizedBox(height: 12),
                Text(
                  kWipeWarning,
                  style: TextStyle(
                    color: PyxisPalette.of(ctx).warning,
                    fontSize: 12,
                  ),
                ),
              ],
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              style: FilledButton.styleFrom(
                backgroundColor: PyxisPalette.of(ctx).danger,
              ),
              onPressed: () => Navigator.of(ctx).pop(true),
              child: const Text('Encrypt & delete originals'),
            ),
          ],
        ),
      );
      if (ok == true) {
        current = await browser.confirmPendingImport(
          pending.token,
          wipe: !isPlainDelete,
          delete: isPlainDelete,
        );
      } else {
        browser.app.backend.discardImport(pending.token);
        return;
      }
      continue;
    }

    return;
  }
}
