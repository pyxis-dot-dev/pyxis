import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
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
    return Container(
      width: 260,
      decoration: const BoxDecoration(
        color: PyxisColors.panel,
        border: Border(right: BorderSide(color: PyxisColors.line)),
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
          const Divider(height: 1),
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
        ],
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
      padding: const EdgeInsets.symmetric(vertical: 6),
      itemCount: rows.length,
      itemBuilder: (context, idx) {
        final item = rows[idx];
        final node = item.node;
        final isActive = widget.browser.currentFolder == node.path;
        final hasChildren = node.children.isNotEmpty;
        final isCollapsed = _collapsed.contains(node.path);

        return InkWell(
          onTap: () {
            widget.browser.navigateTo(node.path);
            widget.onNavigateDone?.call();
          },
          child: Container(
            color: isActive ? PyxisColors.accent.withValues(alpha: 0.16) : null,
            padding: EdgeInsets.only(
              left: 8.0 + item.depth * 14.0,
              right: 10,
              top: 6,
              bottom: 6,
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
                      child: PyxisIcon(
                        isCollapsed ? 'chevron-right' : 'chevron-left',
                        size: 14,
                        color: PyxisColors.muted,
                      ),
                    ),
                  )
                else
                  const SizedBox(width: 18),
                PyxisIcon(
                  node.path.isEmpty ? 'house' : 'folder',
                  size: 15,
                  color: isActive ? PyxisColors.accent : PyxisColors.muted,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    node.name,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 13,
                      fontWeight: isActive ? FontWeight.w600 : FontWeight.w400,
                      color: isActive ? PyxisColors.accent : PyxisColors.text,
                    ),
                  ),
                ),
                Text(
                  '${node.totalFiles}',
                  style: const TextStyle(fontSize: 11, color: PyxisColors.muted),
                ),
              ],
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
    final tags = browser.entryList.tags;
    final readOnly = browser.entryList.tagsReadOnly;

    if (tags.isEmpty) {
      return const Center(
        child: Padding(
          padding: EdgeInsets.all(20),
          child: Text(
            'No tags yet.\nSelect files and choose Tag to organize them.',
            textAlign: TextAlign.center,
            style: TextStyle(color: PyxisColors.muted, fontSize: 13),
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
            selected: browser.activeTags.contains(t.name),
            leading: PyxisIcon(
              'tag',
              size: 15,
              color: browser.activeTags.contains(t.name)
                  ? PyxisColors.accent
                  : PyxisColors.muted,
            ),
            title: Text(t.name, overflow: TextOverflow.ellipsis),
            trailing: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  '${t.count}',
                  style: const TextStyle(color: PyxisColors.muted, fontSize: 12),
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
