import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/browser/browser_controller.dart';

/// The deleted files of the vault: to put back, or to delete for good.
class TrashScreen extends StatefulWidget {
  const TrashScreen({super.key, required this.browser});

  final BrowserController browser;

  @override
  State<TrashScreen> createState() => _TrashScreenState();
}

class _TrashScreenState extends State<TrashScreen> {
  List<FfiTrashItem>? _items;
  bool _busy = true;
  PyxisUiError? _error;

  bool get _readOnly => widget.browser.app.vaultInfo?.readOnly ?? false;

  @override
  void initState() {
    super.initState();
    _run(() async {});
  }

  /// Does [change], then shows what is in the trash.
  Future<void> _run(Future<void> Function() change) async {
    final app = widget.browser.app;
    setState(() {
      _busy = true;
      _error = null;
    });
    final release = app.autoLock.beginHold();
    PyxisUiError? error;
    try {
      await change();
    } catch (e) {
      error = PyxisUiError.from(e);
    }
    List<FfiTrashItem>? items;
    try {
      items = await app.backend.trashList();
    } catch (e) {
      error ??= PyxisUiError.from(e);
    } finally {
      release();
    }
    if (!mounted) return;
    setState(() {
      _busy = false;
      _error = error;
      _items = items ?? _items;
    });
  }

  Future<void> _restore(List<FfiTrashItem> items) =>
      _run(() => widget.browser.restoreFromTrash([for (final i in items) i.id]));

  Future<void> _delete(List<FfiTrashItem> items) async {
    final files = items.where((i) => !i.isFolder).length;
    final what = files == 0
        ? plural(items.length, 'folder')
        : plural(files, 'file');
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Delete for good?'),
        content: Text(
          'This deletes $what from the vault for good. '
          'This cannot be undone.',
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
            child: const Text('Delete for good'),
          ),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    await _run(
      () => widget.browser.app.backend.trashDelete([
        for (final i in items) i.id,
      ]),
    );
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final items = _items ?? const <FfiTrashItem>[];
    // What was deleted together stays together. The latest comes first.
    final groups = <int, List<FfiTrashItem>>{};
    for (final item in items) {
      groups.putIfAbsent(item.deletedAt.toInt(), () => []).add(item);
    }
    final rows = <Object>[
      for (final MapEntry(key: time, value: group) in groups.entries) ...[
        (time, group),
        ...group,
      ],
    ];
    return Scaffold(
      appBar: AppBar(
        title: const Text('Trash'),
        actions: [
          if (items.isNotEmpty && !_readOnly)
            TextButton.icon(
              key: const Key('empty-trash'),
              icon: PyxisIcon('trash-2', size: 14, color: p.danger),
              label: Text('Empty trash', style: TextStyle(color: p.danger)),
              onPressed: _busy ? null : () => _delete(items),
            ),
          const SizedBox(width: 8),
        ],
      ),
      body: Column(
        children: [
          if (_busy) const LinearProgressIndicator(minHeight: 2),
          if (_error case final error?)
            Padding(
              padding: const EdgeInsets.all(12),
              child: Text(error.message, style: TextStyle(color: p.danger)),
            ),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
            child: Text(
              'Deleted files stay here for at least 30 days. After that they '
              'are deleted for good the next time you add or delete something. '
              'Until then they need space in the vault.',
              style: TextStyle(color: p.muted, fontSize: 13),
            ),
          ),
          Expanded(
            child: items.isEmpty
                ? Center(
                    child: _busy
                        ? null
                        : Text(
                            'The trash is empty.',
                            style: TextStyle(color: p.muted),
                          ),
                  )
                : ListView.builder(
                    padding: const EdgeInsets.fromLTRB(8, 4, 8, 16),
                    itemCount: rows.length,
                    itemBuilder: (_, i) => switch (rows[i]) {
                      (final int time, final List<FfiTrashItem> group) =>
                        _buildHeading(p, time, group),
                      final FfiTrashItem item => _buildItem(p, item),
                      _ => const SizedBox.shrink(),
                    },
                  ),
          ),
        ],
      ),
    );
  }

  Widget _buildHeading(PyxisPalette p, int time, List<FfiTrashItem> group) {
    final at = DateTime.fromMillisecondsSinceEpoch(time);
    String two(int n) => n.toString().padLeft(2, '0');
    final bytes = group.fold(BigInt.zero, (sum, i) => sum + i.size);
    return Padding(
      padding: const EdgeInsets.fromLTRB(8, 14, 8, 2),
      child: Row(
        children: [
          Expanded(
            child: Text(
              'Deleted ${at.year}-${two(at.month)}-${two(at.day)} '
              '${two(at.hour)}:${two(at.minute)} · '
              '${formatSize(bytes.toInt())}',
              style: TextStyle(color: p.muted, fontWeight: FontWeight.w600),
            ),
          ),
          if (group.length > 1 && !_readOnly)
            TextButton(
              onPressed: _busy ? null : () => _restore(group),
              child: Text('Restore all ${group.length}'),
            ),
        ],
      ),
    );
  }

  Widget _buildItem(PyxisPalette p, FfiTrashItem item) => ListTile(
    dense: true,
    leading: PyxisIcon(item.isFolder ? 'folder' : 'file', size: 16, color: p.muted),
    title: Text(item.name),
    subtitle: item.isFolder ? null : Text(formatSize(item.size.toInt())),
    trailing: _readOnly
        ? null
        : Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              IconButton(
                icon: const PyxisIcon('rotate-ccw', size: 16),
                tooltip: 'Restore',
                onPressed: _busy ? null : () => _restore([item]),
              ),
              IconButton(
                icon: PyxisIcon('trash-2', size: 16, color: p.danger),
                tooltip: 'Delete for good',
                onPressed: _busy ? null : () => _delete([item]),
              ),
            ],
          ),
  );
}
