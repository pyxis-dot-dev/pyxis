import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_tree.dart';

/// Computes a fuzzy match score for [query] against [candidate], or `null` if
/// [query] does not match. Higher scores indicate tighter matches:
/// exact > prefix > word boundary > contiguous substring > ordered subsequence.
int? fuzzyMatchScore(String query, String candidate) {
  final q = query.trim().toLowerCase();
  if (q.isEmpty) return 1;
  final c = candidate.toLowerCase();
  if (c == q) return 1000;
  if (c.startsWith(q)) return 800 - (c.length - q.length).clamp(0, 200);

  final sub = c.indexOf(q);
  if (sub >= 0) {
    final prev = c.codeUnitAt(sub - 1);
    final atBoundary =
        prev == 0x20 || prev == 0x2F || prev == 0x5F || prev == 0x2D || prev == 0x2E;
    return (atBoundary ? 600 : 400) - sub.clamp(0, 200);
  }

  // Ordered subsequence match.
  var qi = 0;
  var bonus = 0;
  var prevMatch = -2;
  for (var ci = 0; ci < c.length && qi < q.length; ci++) {
    if (c.codeUnitAt(ci) == q.codeUnitAt(qi)) {
      if (ci == prevMatch + 1) bonus += 15;
      prevMatch = ci;
      qi++;
    }
  }
  if (qi == q.length) {
    return 150 + bonus - (c.length - q.length).clamp(0, 100);
  }
  return null;
}

/// One selectable item inside Pyxis's global `Ctrl+K` command palette.
class CommandPaletteItem {
  const CommandPaletteItem({
    required this.title,
    required this.category,
    required this.icon,
    required this.onSelected,
    this.subtitle = '',
    this.shortcut = '',
    this.searchText,
  });

  final String title;
  final String subtitle;
  final String category;
  final String icon;
  final String shortcut;
  final String? searchText;
  final VoidCallback onSelected;

  String get haystack => searchText ?? '$title $subtitle $category';
}

/// Builds the full searchable command palette index for the active vault.
List<CommandPaletteItem> buildCommandPaletteItems({
  required PyxisAppController app,
  required BrowserController browser,
  required void Function(FfiEntryInfo entry) onOpenEntry,
  VoidCallback? onNewTextNote,
  VoidCallback? onNewFolder,
  VoidCallback? onAddFiles,
  VoidCallback? onStartSlideshow,
  VoidCallback? onOpenSettings,
  VoidCallback? onOpenContainerTools,
}) {
  final readOnly = app.vaultInfo?.readOnly ?? false;
  final features = app.vaultInfo?.features;
  final items = <CommandPaletteItem>[];

  // ---- Actions ------------------------------------------------------------
  if (!readOnly && (features?.import_ ?? true)) {
    if (onNewTextNote != null) {
      items.add(
        CommandPaletteItem(
          title: 'New text note',
          subtitle: 'Create an encrypted Markdown or plain-text note here',
          category: 'Action',
          icon: 'file-text',
          shortcut: 'Ctrl+N',
          onSelected: onNewTextNote,
        ),
      );
    }
    if (onNewFolder != null && (features?.folders ?? true)) {
      items.add(
        CommandPaletteItem(
          title: 'New folder',
          subtitle: 'Create a subfolder in the current directory',
          category: 'Action',
          icon: 'folder-plus',
          shortcut: 'Ctrl+Shift+N',
          onSelected: onNewFolder,
        ),
      );
    }
    if (onAddFiles != null) {
      items.add(
        CommandPaletteItem(
          title: 'Add files to vault',
          subtitle: 'Encrypt and import files into the current folder',
          category: 'Action',
          icon: 'plus',
          onSelected: onAddFiles,
        ),
      );
    }
  }
  if (onStartSlideshow != null) {
    items.add(
      CommandPaletteItem(
        title: 'Start photo slideshow',
        subtitle: 'Launch full-screen slideshow of images in scope',
        category: 'Action',
        icon: 'play',
        onSelected: onStartSlideshow,
      ),
    );
  }
  items.add(
    CommandPaletteItem(
      title: app.surfaceTheme == PyxisSurfaceTheme.amoled
          ? 'Switch to Midnight Slate theme'
          : 'Switch to AMOLED Pure Black theme',
      subtitle: 'Toggle OLED true-black background',
      category: 'Action',
      icon: 'sliders-horizontal',
      onSelected: app.toggleAmoledTheme,
    ),
  );
  if (onOpenContainerTools != null) {
    items.add(
      CommandPaletteItem(
        title: 'Vault info & maintenance',
        subtitle: 'Check integrity, grow capacity, or compact free pages',
        category: 'Action',
        icon: 'info',
        onSelected: onOpenContainerTools,
      ),
    );
  }
  if (onOpenSettings != null) {
    items.add(
      CommandPaletteItem(
        title: 'Settings & security',
        subtitle: 'Appearance, auto-lock, password change, rekey',
        category: 'Action',
        icon: 'settings',
        onSelected: onOpenSettings,
      ),
    );
  }
  items.add(
    CommandPaletteItem(
      title: 'Lock vault',
      subtitle: 'Wipe RAM keys and return to lock screen',
      category: 'Action',
      icon: 'lock',
      onSelected: () => app.lockVault(),
    ),
  );

  // ---- Folders ------------------------------------------------------------
  final list = browser.entryList;
  final seenFolders = <String>{};
  void collectFolders(FolderNode node) {
    if (node.path.isNotEmpty && seenFolders.add(node.path)) {
      items.add(
        CommandPaletteItem(
          title: node.name,
          subtitle: node.path,
          category: 'Folder',
          icon: 'folder-fill',
          onSelected: () => browser.navigateTo(node.path),
        ),
      );
    }
    for (final child in node.children) {
      collectFolders(child);
    }
  }

  collectFolders(browser.folderTree);

  // ---- Tags ---------------------------------------------------------------
  for (final tag in list.tags) {
    items.add(
      CommandPaletteItem(
        title: '#${tag.name}',
        subtitle: '${plural(tag.count.toInt(), 'file')} · Toggle tag filter',
        category: 'Tag',
        icon: 'tag',
        searchText: '#${tag.name} ${tag.name} tag',
        onSelected: () => browser.toggleTagFilter(tag.name),
      ),
    );
  }

  // ---- Files --------------------------------------------------------------
  for (final entry in list.entries) {
    final name = entry.name.split('/').last;
    final parent = parentFolderOf(entry.name);
    final icon = switch (entry.kind) {
      'image' => 'image',
      'video' => 'film',
      'archive' => 'archive',
      'pdf' => 'file-pdf',
      'text' => 'file-text',
      _ => 'file',
    };
    items.add(
      CommandPaletteItem(
        title: name,
        subtitle:
            '${parent.isEmpty ? 'Vault' : parent} · ${formatSize(entry.size.toInt())}',
        category: 'File',
        icon: icon,
        searchText: '${entry.name} ${entry.tags.join(' ')}',
        onSelected: () {
          if (parent != browser.currentFolder) {
            browser.navigateTo(parent);
          }
          onOpenEntry(entry);
        },
      ),
    );
  }

  return items;
}

/// Opens the global fuzzy command palette dialog (`Ctrl+K` / `Cmd+K`).
Future<void> showCommandPalette(
  BuildContext context, {
  required List<CommandPaletteItem> items,
}) async {
  await showDialog<void>(
    context: context,
    barrierColor: Colors.black.withValues(alpha: 0.65),
    builder: (_) => _CommandPaletteDialog(items: items),
  );
}

class _CommandPaletteDialog extends StatefulWidget {
  const _CommandPaletteDialog({required this.items});

  final List<CommandPaletteItem> items;

  @override
  State<_CommandPaletteDialog> createState() => _CommandPaletteDialogState();
}

class _CommandPaletteDialogState extends State<_CommandPaletteDialog> {
  final TextEditingController _queryCtrl = TextEditingController();
  final FocusNode _inputFocus = FocusNode();
  int _selectedIdx = 0;

  @override
  void initState() {
    super.initState();
    _queryCtrl.addListener(() {
      if (mounted) {
        setState(() => _selectedIdx = 0);
      }
    });
  }

  @override
  void dispose() {
    _queryCtrl.dispose();
    _inputFocus.dispose();
    super.dispose();
  }

  List<CommandPaletteItem> _filtered() {
    final q = _queryCtrl.text.trim();
    if (q.isEmpty) {
      return widget.items.take(30).toList();
    }
    final scored = <(int, CommandPaletteItem)>[];
    for (final item in widget.items) {
      final score = fuzzyMatchScore(q, item.haystack);
      if (score != null) {
        scored.add((score, item));
      }
    }
    scored.sort((a, b) => b.$1.compareTo(a.$1));
    return scored.take(30).map((e) => e.$2).toList();
  }

  void _run(CommandPaletteItem item) {
    Navigator.of(context).pop();
    item.onSelected();
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final matches = _filtered();
    final safeIdx = matches.isEmpty
        ? -1
        : _selectedIdx.clamp(0, matches.length - 1);

    return CallbackShortcuts(
      bindings: <ShortcutActivator, VoidCallback>{
        const SingleActivator(LogicalKeyboardKey.arrowDown): () {
          if (matches.isNotEmpty) {
            setState(() => _selectedIdx = (safeIdx + 1) % matches.length);
          }
        },
        const SingleActivator(LogicalKeyboardKey.arrowUp): () {
          if (matches.isNotEmpty) {
            setState(
              () => _selectedIdx =
                  (safeIdx - 1 + matches.length) % matches.length,
            );
          }
        },
        const SingleActivator(LogicalKeyboardKey.enter): () {
          if (safeIdx >= 0) _run(matches[safeIdx]);
        },
        const SingleActivator(LogicalKeyboardKey.escape): () =>
            Navigator.of(context).pop(),
      },
      child: Dialog(
        backgroundColor: p.panel,
        insetPadding: const EdgeInsets.symmetric(horizontal: 20, vertical: 32),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: BorderSide(color: p.line),
        ),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 560, maxHeight: 480),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(14, 14, 14, 10),
                child: TextField(
                  controller: _queryCtrl,
                  focusNode: _inputFocus,
                  autofocus: true,
                  decoration: InputDecoration(
                    hintText: 'Jump to file, folder, #tag, or command…',
                    prefixIcon: Padding(
                      padding: const EdgeInsets.all(11),
                      child: PyxisIcon('search', size: 16, color: p.accent),
                    ),
                    suffixIcon: _queryCtrl.text.isNotEmpty
                        ? IconButton(
                            icon: const PyxisIcon('x', size: 15),
                            onPressed: _queryCtrl.clear,
                          )
                        : null,
                  ),
                  onSubmitted: (_) {
                    if (safeIdx >= 0) _run(matches[safeIdx]);
                  },
                ),
              ),
              Divider(height: 1, color: p.line),
              Flexible(
                child: matches.isEmpty
                    ? Padding(
                        padding: const EdgeInsets.all(28),
                        child: Text(
                          'No matching files, folders, or commands.',
                          style: TextStyle(color: p.muted),
                        ),
                      )
                    : ListView.builder(
                        shrinkWrap: true,
                        padding: const EdgeInsets.symmetric(vertical: 6),
                        itemCount: matches.length,
                        itemBuilder: (_, idx) {
                          final item = matches[idx];
                          final active = idx == safeIdx;
                          return InkWell(
                            onTap: () => _run(item),
                            onHover: (hovering) {
                              if (hovering && _selectedIdx != idx) {
                                setState(() => _selectedIdx = idx);
                              }
                            },
                            child: Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 14,
                                vertical: 9,
                              ),
                              color: active
                                  ? p.accent.withValues(alpha: 0.14)
                                  : Colors.transparent,
                              child: Row(
                                children: [
                                  PyxisIcon(
                                    item.icon,
                                    size: 17,
                                    color: active ? p.accent : p.muted,
                                  ),
                                  const SizedBox(width: 12),
                                  Expanded(
                                    child: Column(
                                      crossAxisAlignment:
                                          CrossAxisAlignment.start,
                                      mainAxisSize: MainAxisSize.min,
                                      children: [
                                        Text(
                                          item.title,
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: TextStyle(
                                            fontSize: 13.5,
                                            fontWeight: active
                                                ? FontWeight.w600
                                                : FontWeight.w500,
                                            color: p.text,
                                          ),
                                        ),
                                        if (item.subtitle.isNotEmpty)
                                          Text(
                                            item.subtitle,
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: TextStyle(
                                              fontSize: 11.5,
                                              color: p.muted,
                                            ),
                                          ),
                                      ],
                                    ),
                                  ),
                                  const SizedBox(width: 8),
                                  if (item.shortcut.isNotEmpty)
                                    Container(
                                      padding: const EdgeInsets.symmetric(
                                        horizontal: 6,
                                        vertical: 2,
                                      ),
                                      decoration: BoxDecoration(
                                        color: p.panel2,
                                        borderRadius: BorderRadius.circular(5),
                                        border: Border.all(color: p.line),
                                      ),
                                      child: Text(
                                        item.shortcut,
                                        style: TextStyle(
                                          fontFamily: 'monospace',
                                          fontSize: 10.5,
                                          color: p.muted,
                                        ),
                                      ),
                                    )
                                  else
                                    Text(
                                      item.category,
                                      style: TextStyle(
                                        fontSize: 11,
                                        color: p.muted,
                                      ),
                                    ),
                                ],
                              ),
                            ),
                          );
                        },
                      ),
              ),
              Divider(height: 1, color: p.line),
              Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 14,
                  vertical: 7,
                ),
                child: Row(
                  children: [
                    Text(
                      '↑↓ navigate · Enter open · Esc close',
                      style: TextStyle(fontSize: 11, color: p.muted),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
