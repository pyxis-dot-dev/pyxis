import 'dart:async';
import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/trash_screen.dart';
import 'package:pyxis/features/browser/vault_tree.dart';

/// Responsive sidebar / mobile drawer containing the Folder Tree and Tag Cloud.
class BrowserSidebar extends StatelessWidget {
  const BrowserSidebar({
    super.key,
    required this.browser,
    this.onNavigateDone,
  });

  final BrowserController browser;
  final VoidCallback? onNavigateDone;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Material(
      color: p.panel,
      child: Container(
        width: 260,
        decoration: BoxDecoration(
          border: Border(right: BorderSide(color: p.line)),
        ),
        child: Column(
        children: [
          Padding(
            padding: const EdgeInsets.all(10),
            child: SegmentedButton<SidebarTab>(
              segments: const [
                ButtonSegment(
                  value: SidebarTab.folders,
                  icon: PyxisIcon('folder-tree', size: 15),
                  label: Text('Folders'),
                ),
                ButtonSegment(
                  value: SidebarTab.tags,
                  icon: PyxisIcon('tags', size: 15),
                  label: Text('Tags'),
                ),
              ],
              selected: {browser.sidebarTab},
              onSelectionChanged: (s) => browser.setSidebarTab(s.first),
            ),
          ),
          Divider(height: 1, color: p.line),
          Expanded(
            child: browser.sidebarTab == SidebarTab.folders
                ? _FolderTreeList(
                    browser: browser,
                    onNavigateDone: onNavigateDone,
                  )
                : _TagCloudList(
                    browser: browser,
                    onNavigateDone: onNavigateDone,
                  ),
          ),
          Divider(height: 1, color: p.line),
          ListTile(
            key: const Key('open-trash'),
            dense: true,
            leading: PyxisIcon('trash-2', size: 15, color: p.muted),
            title: const Text('Trash'),
            onTap: () {
              final navigator = Navigator.of(context);
              onNavigateDone?.call();
              unawaited(
                navigator.push(
                  MaterialPageRoute<void>(
                    builder: (_) => TrashScreen(browser: browser),
                  ),
                ),
              );
            },
          ),
        ],
      ),
      ),
    );
  }
}

class _FolderTreeList extends StatefulWidget {
  const _FolderTreeList({required this.browser, this.onNavigateDone});

  final BrowserController browser;
  final VoidCallback? onNavigateDone;

  @override
  State<_FolderTreeList> createState() => _FolderTreeListState();
}

class _FolderTreeListState extends State<_FolderTreeList> {
  final Set<String> _collapsed = {};

  @override
  Widget build(BuildContext context) {
    final root = widget.browser.folderTree;
    final rows = <({FolderNode node, int depth})>[];

    void walk(FolderNode node, int depth) {
      rows.add((node: node, depth: depth));
      if (_collapsed.contains(node.path)) return;
      for (final child in node.children) {
        walk(child, depth + 1);
      }
    }

    walk(root, 0);

    return ListView.builder(
      padding: const EdgeInsets.symmetric(vertical: 8, horizontal: 6),
      itemCount: rows.length,
      itemBuilder: (context, idx) {
        final p = PyxisPalette.of(context);
        final item = rows[idx];
        final node = item.node;
        final isActive = widget.browser.currentFolder == node.path;
        final hasChildren = node.children.isNotEmpty;
        final isCollapsed = _collapsed.contains(node.path);

        return Padding(
          padding: const EdgeInsets.symmetric(vertical: 1),
          child: Material(
            color: isActive ? p.accent.withValues(alpha: 0.16) : Colors.transparent,
            borderRadius: BorderRadius.circular(8),
            clipBehavior: Clip.antiAlias,
            child: InkWell(
              onTap: () {
                widget.browser.navigateTo(node.path);
                widget.onNavigateDone?.call();
              },
              child: Padding(
                padding: EdgeInsets.only(
                  left: 6.0 + item.depth * 14.0,
                  right: 10,
                  top: 7,
                  bottom: 7,
                ),
                child: Row(
                  children: [
                    if (hasChildren)
                      GestureDetector(
                        onTap: () => setState(() {
                          if (!_collapsed.remove(node.path)) {
                            _collapsed.add(node.path);
                          }
                        }),
                        child: Padding(
                          padding: const EdgeInsets.only(right: 4),
                          child: Transform.rotate(
                            angle: isCollapsed ? 0.0 : math.pi / 2,
                            child: PyxisIcon(
                              'chevron-right',
                              size: 14,
                              color: p.muted,
                            ),
                          ),
                        ),
                      )
                    else
                      const SizedBox(width: 18),
                    PyxisIcon(
                      node.path.isEmpty ? 'house' : 'folder',
                      size: 15,
                      color: isActive ? p.accent : p.muted,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        node.name,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 13,
                          fontWeight: isActive ? FontWeight.w600 : FontWeight.w400,
                          color: isActive ? p.accent : p.text,
                        ),
                      ),
                    ),
                    Text(
                      '${node.totalFiles}',
                      style: TextStyle(
                        fontSize: 11,
                        color: isActive ? p.accent.withValues(alpha: 0.85) : p.muted,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        );
      },
    );
  }
}

class _TagCloudList extends StatelessWidget {
  const _TagCloudList({required this.browser, this.onNavigateDone});

  final BrowserController browser;
  final VoidCallback? onNavigateDone;

  Future<void> _renameTag(BuildContext context, String tag) async {
    final ctrl = TextEditingController(text: tag);
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Rename tag'),
        content: TextField(
          enableIMEPersonalizedLearning: false,
          controller: ctrl,
          autofocus: true,
          decoration: const InputDecoration(labelText: 'New tag name'),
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
    if (ok == true) {
      await browser.renameGlobalTag(tag, ctrl.text);
    }
    ctrl.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final tags = browser.entryList.tags;
    final readOnly = browser.entryList.tagsReadOnly;

    if (tags.isEmpty) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Text(
            'No tags yet.\nSelect files and choose Tag to organize them.',
            textAlign: TextAlign.center,
            style: TextStyle(color: p.muted, fontSize: 13),
          ),
        ),
      );
    }

    return ListView(
      padding: const EdgeInsets.all(10),
      children: [
        if (browser.activeTags.isNotEmpty) ...[
          Align(
            alignment: Alignment.centerRight,
            child: TextButton(
              onPressed: browser.clearTagFilters,
              child: const Text('Clear tag filters'),
            ),
          ),
        ],
        for (final t in tags)
          ListTile(
            dense: true,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(8),
            ),
            selected: browser.activeTags.contains(t.name),
            selectedTileColor: p.accent.withValues(alpha: 0.16),
            selectedColor: p.accent,
            leading: PyxisIcon(
              'tag',
              size: 15,
              color: browser.activeTags.contains(t.name) ? p.accent : p.muted,
            ),
            title: Text(t.name, overflow: TextOverflow.ellipsis),
            trailing: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  '${t.count}',
                  style: TextStyle(color: p.muted, fontSize: 12),
                ),
                if (!readOnly)
                  PopupMenuButton<String>(
                    iconSize: 16,
                    onSelected: (action) {
                      if (action == 'rename') {
                        _renameTag(context, t.name);
                      } else if (action == 'delete') {
                        browser.deleteGlobalTag(t.name);
                      }
                    },
                    itemBuilder: (_) => const [
                      PopupMenuItem(value: 'rename', child: Text('Rename tag')),
                      PopupMenuItem(value: 'delete', child: Text('Delete tag')),
                    ],
                  ),
              ],
            ),
            onTap: () {
              browser.toggleTagFilter(t.name);
              onNavigateDone?.call();
            },
          ),
      ],
    );
  }
}
