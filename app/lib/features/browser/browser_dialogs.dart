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
    final rawName = _ctrl.text.trim();
    if (rawName.isEmpty) {
      Navigator.of(context).pop();
      return;
    }
    final hasExtension =
        rawName.contains('.') &&
        !rawName.startsWith('.') &&
        !rawName.endsWith('.');
    Navigator.of(context).pop(hasExtension ? rawName : '$rawName$_defaultExt');
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('New text note'),
      content: SizedBox(
        width: 360,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            TextField(
              controller: _ctrl,
              autofocus: true,
              decoration: InputDecoration(
                labelText: 'File name',
                hintText: 'notes$_defaultExt',
              ),
              onSubmitted: (_) => _submit(),
            ),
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
                    color: PyxisPalette.of(context).muted,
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
  final ctrl = TextEditingController(text: item.name);
  final ok = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: const Text('Rename'),
      content: TextField(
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
Future<void> showDeleteConfirmDialog(
  BuildContext context,
  BrowserController browser,
) async {
  final n = browser.selectionCount;
  if (n == 0) return;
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
    await browser.deleteSelected();
  }
}

/// Tag management dialog for adding a tag to the selection.
Future<void> showAddTagDialog(
  BuildContext context,
  BrowserController browser,
) async {
  final ctrl = TextEditingController();
  final ok = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: const Text('Add tag to selection'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          TextField(
            controller: ctrl,
            autofocus: true,
            decoration: const InputDecoration(
              labelText: 'Tag name',
              hintText: 'Vacation',
            ),
            onSubmitted: (_) => Navigator.of(ctx).pop(true),
          ),
          if (browser.entryList.tags.isNotEmpty) ...[
            const SizedBox(height: 12),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                for (final t in browser.entryList.tags.take(12))
                  ActionChip(
                    label: Text(t.name),
                    onPressed: () {
                      ctrl.text = t.name;
                    },
                  ),
              ],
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
          onPressed: () => Navigator.of(ctx).pop(true),
          child: const Text('Add tag'),
        ),
      ],
    ),
  );
  if (ok == true) {
    await browser.addTagToSelection(ctrl.text);
  }
  ctrl.dispose();
}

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
      final ok = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('Grow vault container?'),
          content: Text(
            'This import needs more reserved space.\n\n'
            'Current size: ${formatSize(grow.currentBytes.toInt())}\n'
            'New size: ${formatSize(grow.proposedBytes.toInt())} '
            '(+${formatSize(grow.extraBytes.toInt())})'
            '${grow.availableBytes != null ? '\nFree space: ${formatSize(grow.availableBytes!.toInt())}' : ''}',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(true),
              child: const Text('Grow & import'),
            ),
          ],
        ),
      );
      if (ok == true) {
        current = await browser.confirmPendingGrow(grow.token);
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
