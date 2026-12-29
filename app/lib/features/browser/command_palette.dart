import 'dart:async';

import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/backend.dart';
import 'package:pyxis/core/errors.dart';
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
  VoidCallback? onOpenAppearance,
  VoidCallback? onOpenContainerTools,
  VoidCallback? onOpenMerge,
  VoidCallback? onSetOsPhrase,
}) {
  final readOnly = app.vaultInfo?.readOnly ?? false;
  final isRemote = app.vaultInfo?.remote ?? false;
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
      title: app.surfaceTheme == PyxisDarkSurface.amoled
          ? 'Switch to Midnight Slate theme'
          : 'Switch to AMOLED Pure Black theme',
      subtitle: 'Toggle OLED true-black background',
      category: 'Action',
      icon: 'sliders-horizontal',
      onSelected: app.toggleAmoledTheme,
    ),
  );
  items.add(
    CommandPaletteItem(
      title: 'Switch to Light theme',
      subtitle: 'Use the light surface palette',
      category: 'Appearance',
      icon: 'sliders-horizontal',
      onSelected: () => app.setThemeMode(PyxisThemeMode.light),
    ),
  );
  items.add(
    CommandPaletteItem(
      title: 'Switch to Dark theme',
      subtitle: 'Use the dark surface palette',
      category: 'Appearance',
      icon: 'sliders-horizontal',
      onSelected: () => app.setThemeMode(PyxisThemeMode.dark),
    ),
  );
  items.add(
    CommandPaletteItem(
      title: 'Follow System theme',
      subtitle: 'Automatically switch with the OS light/dark setting',
      category: 'Appearance',
      icon: 'sliders-horizontal',
      onSelected: () => app.setThemeMode(PyxisThemeMode.system),
    ),
  );
  if (onOpenAppearance != null) {
    items.add(
      CommandPaletteItem(
        title: 'Open Appearance & Theme settings',
        subtitle: 'Palettes, accent colors, density, text size, motion',
        category: 'Appearance',
        icon: 'sliders-horizontal',
        onSelected: onOpenAppearance,
      ),
    );
  }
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
  if (onOpenMerge != null && !readOnly && !isRemote) {
    items.add(
      CommandPaletteItem(
        title: 'Merge another copy',
        subtitle: 'Bring in changes from a conflict copy or another vault',
        category: 'Action',
        icon: 'copy',
        onSelected: onOpenMerge,
      ),
    );
  }
  if (onSetOsPhrase != null) {
    items.add(
      CommandPaletteItem(
        title: 'Phrase for this PC',
        subtitle: 'The phrase pyxisOS shows before you type your password',
        category: 'Action',
        icon: 'shield-check',
        onSelected: onSetOsPhrase,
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
      'audio' => 'music',
      'archive' => 'archive',
      'disc' => 'disc',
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

/// Opens the global fuzzy command palette (`Ctrl+K` / `Cmd+K` on desktop,
/// draggable modal bottom sheet on mobile widths).
///
/// When [searchNotes] and [onOpenNoteHit] are provided, typing 2+ characters
/// also runs a debounced in-RAM full-text search across encrypted notes and
/// shows matching lines with snippets.
Future<void> showCommandPalette(
  BuildContext context, {
  required List<CommandPaletteItem> items,
  Future<List<TextSearchHit>> Function(String query)? searchNotes,
  void Function(TextSearchHit hit, String query)? onOpenNoteHit,
  String initialQuery = '',
}) async {
  if (PyxisBreakpoints.isMobile(context)) {
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      backgroundColor: Colors.transparent,
      barrierColor: Colors.black.withValues(alpha: 0.65),
      builder: (_) => _CommandPaletteDialog(
        items: items,
        searchNotes: searchNotes,
        onOpenNoteHit: onOpenNoteHit,
        initialQuery: initialQuery,
        asBottomSheet: true,
      ),
    );
    return;
  }
  await showDialog<void>(
    context: context,
    barrierColor: Colors.black.withValues(alpha: 0.65),
    builder: (_) => _CommandPaletteDialog(
      items: items,
      searchNotes: searchNotes,
      onOpenNoteHit: onOpenNoteHit,
      initialQuery: initialQuery,
      asBottomSheet: false,
    ),
  );
}

class _CommandPaletteDialog extends StatefulWidget {
  const _CommandPaletteDialog({
    required this.items,
    this.searchNotes,
    this.onOpenNoteHit,
    this.initialQuery = '',
    this.asBottomSheet = false,
  });

  final List<CommandPaletteItem> items;
  final Future<List<TextSearchHit>> Function(String query)? searchNotes;
  final void Function(TextSearchHit hit, String query)? onOpenNoteHit;
  final String initialQuery;
  final bool asBottomSheet;

  @override
  State<_CommandPaletteDialog> createState() => _CommandPaletteDialogState();
}

class _CommandPaletteDialogState extends State<_CommandPaletteDialog> {
  final TextEditingController _queryCtrl = TextEditingController();
  final FocusNode _inputFocus = FocusNode();
  final ScrollController _listScrollCtrl = ScrollController();
  final Map<int, GlobalKey> _itemKeys = {};
  int _selectedIdx = 0;
  Timer? _noteSearchTimer;
  int _searchGen = 0;
  bool _searchSent = false;
  bool _searchingNotes = false;
  String? _noteError;
  List<CommandPaletteItem> _noteItems = const [];

  @override
  void initState() {
    super.initState();
    final initial = widget.initialQuery.trim();
    if (initial.isNotEmpty) {
      _queryCtrl.text = initial;
      _queryCtrl.selection = TextSelection.collapsed(offset: initial.length);
    }
    _queryCtrl.addListener(_onQueryChanged);
    if (initial.length >= 2) {
      _scheduleNoteSearch(initial);
    }
  }

  void _onQueryChanged() {
    if (!mounted) return;
    final q = _queryCtrl.text.trim();
    setState(() => _selectedIdx = 0);
    if (_listScrollCtrl.hasClients) {
      _listScrollCtrl.jumpTo(0.0);
    }
    _scheduleNoteSearch(q);
  }

  void _scrollSelectionIntoView(int idx, int totalCount) {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !_listScrollCtrl.hasClients || totalCount <= 0) return;
      final pos = _listScrollCtrl.position;
      final itemCtx = _itemKeys[idx]?.currentContext;
      if (itemCtx != null) {
        final renderObj = itemCtx.findRenderObject();
        if (renderObj != null) {
          final viewport = RenderAbstractViewport.of(renderObj);
          final topOffset = viewport.getOffsetToReveal(renderObj, 0.0).offset;
          final bottomOffset =
              viewport.getOffsetToReveal(renderObj, 1.0).offset;
          if (topOffset < pos.pixels) {
            _listScrollCtrl.jumpTo(
              topOffset.clamp(pos.minScrollExtent, pos.maxScrollExtent),
            );
          } else if (bottomOffset > pos.pixels) {
            _listScrollCtrl.jumpTo(
              bottomOffset.clamp(pos.minScrollExtent, pos.maxScrollExtent),
            );
          }
          return;
        }
      }
      final fraction = totalCount <= 1 ? 0.0 : idx / (totalCount - 1);
      final target = (pos.maxScrollExtent * fraction)
          .clamp(pos.minScrollExtent, pos.maxScrollExtent);
      _listScrollCtrl.jumpTo(target);
    });
  }

  void _scheduleNoteSearch(String q) {
    _noteSearchTimer?.cancel();
    final searcher = widget.searchNotes;
    final onHit = widget.onOpenNoteHit;
    // An answer to an earlier search is not wanted any more.
    final gen = ++_searchGen;
    if (searcher == null || onHit == null || q.length < 2) {
      _stopNoteSearch();
      setState(() {
        _noteItems = const [];
        _noteError = null;
        _searchingNotes = false;
      });
      return;
    }

    setState(() {
      _searchingNotes = true;
      _noteError = null;
    });
    _noteSearchTimer = Timer(const Duration(milliseconds: 140), () async {
      try {
        _searchSent = true;
        final hits = await searcher(q);
        if (!mounted || gen != _searchGen) return;
        _searchSent = false;
        setState(() {
          _searchingNotes = false;
          _noteItems = [
            for (final hit in hits.take(15))
              CommandPaletteItem(
                title: hit.name.split('/').last,
                subtitle: 'Line ${hit.lineNumber}: ${hit.snippet}',
                category: hit.matchCount > 1
                    ? 'In note (${hit.matchCount})'
                    : 'In note',
                icon: 'file-text',
                onSelected: () => onHit(hit, q),
              ),
          ];
        });
      } catch (e) {
        if (!mounted || gen != _searchGen) return;
        _searchSent = false;
        setState(() {
          _searchingNotes = false;
          _noteItems = const [];
          _noteError = PyxisUiError.from(e).message;
        });
      }
    });
  }

  /// Rust stops the search that is running when another one comes, also one
  /// for nothing. Reading every note of a large vault takes a while.
  void _stopNoteSearch() {
    if (!_searchSent) return;
    _searchSent = false;
    // It fails when the vault was locked, which ends the search too.
    unawaited(widget.searchNotes?.call('').then((_) {}, onError: (_) {}));
  }

  @override
  void dispose() {
    _noteSearchTimer?.cancel();
    _stopNoteSearch();
    _queryCtrl.removeListener(_onQueryChanged);
    _queryCtrl.dispose();
    _inputFocus.dispose();
    _listScrollCtrl.dispose();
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
    final direct = scored.take(24).map((e) => e.$2).toList();
    if (_noteItems.isEmpty) return direct;
    return [...direct, ..._noteItems];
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

    final content = Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        if (widget.asBottomSheet)
          Padding(
            padding: const EdgeInsets.only(top: 10),
            child: Container(
              width: 36,
              height: 4,
              decoration: BoxDecoration(
                color: p.line,
                borderRadius: BorderRadius.circular(2),
              ),
            ),
          ),
        Padding(
          padding: const EdgeInsets.fromLTRB(14, 12, 14, 10),
          child: TextField(
            enableIMEPersonalizedLearning: false,
            controller: _queryCtrl,
            focusNode: _inputFocus,
            autofocus: true,
            decoration: InputDecoration(
              hintText: 'Search files, note text, folders, #tags, or commands…',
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
                    _searchingNotes
                        ? 'Searching inside encrypted notes…'
                        : 'No matching files, note text, folders, or commands.',
                    style: TextStyle(color: p.muted),
                  ),
                )
              : ListView.builder(
                  controller: _listScrollCtrl,
                  shrinkWrap: true,
                  padding: const EdgeInsets.symmetric(vertical: 6),
                  itemCount: matches.length,
                  itemBuilder: (_, idx) {
                    final item = matches[idx];
                    final active = idx == safeIdx;
                    final itemKey = _itemKeys.putIfAbsent(idx, GlobalKey.new);
                    return InkWell(
                      key: itemKey,
                      onTap: () => _run(item),
                      onHover: (hovering) {
                        if (hovering && _selectedIdx != idx) {
                          setState(() => _selectedIdx = idx);
                        }
                      },
                      child: Container(
                        padding: EdgeInsets.symmetric(
                          horizontal: 14,
                          vertical: widget.asBottomSheet ? 11 : 9,
                        ),
                        color: active && !widget.asBottomSheet
                            ? p.accent.withValues(alpha: 0.14)
                            : Colors.transparent,
                        child: Row(
                          children: [
                            PyxisIcon(
                              item.icon,
                              size: 17,
                              color: (active && !widget.asBottomSheet) ||
                                      item.category.startsWith('In note')
                                  ? p.accent
                                  : p.muted,
                            ),
                            const SizedBox(width: 12),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  Text(
                                    item.title,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 13.5,
                                      fontWeight: active && !widget.asBottomSheet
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
                            if (!widget.asBottomSheet &&
                                item.shortcut.isNotEmpty)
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
                                  color: item.category.startsWith('In note')
                                      ? p.accent
                                      : p.muted,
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
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
          child: Row(
            children: [
              Expanded(
                child: Text(
                  _noteError != null
                      ? 'Your notes could not be searched: $_noteError'
                      : _searchingNotes
                      ? 'Searching encrypted notes…'
                      : widget.asBottomSheet
                          ? 'Searches files, inside encrypted notes, #tags & actions'
                          : '↑↓ navigate · Enter open · Esc close',
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 11,
                    color: _noteError != null ? p.danger : p.muted,
                  ),
                ),
              ),
            ],
          ),
        ),
      ],
    );

    return CallbackShortcuts(
      bindings: <ShortcutActivator, VoidCallback>{
        const SingleActivator(LogicalKeyboardKey.arrowDown): () {
          if (matches.isNotEmpty) {
            final next = (safeIdx + 1) % matches.length;
            setState(() => _selectedIdx = next);
            _scrollSelectionIntoView(next, matches.length);
          }
        },
        const SingleActivator(LogicalKeyboardKey.arrowUp): () {
          if (matches.isNotEmpty) {
            final next = (safeIdx - 1 + matches.length) % matches.length;
            setState(() => _selectedIdx = next);
            _scrollSelectionIntoView(next, matches.length);
          }
        },
        const SingleActivator(LogicalKeyboardKey.enter): () {
          if (safeIdx >= 0) _run(matches[safeIdx]);
        },
        const SingleActivator(LogicalKeyboardKey.escape): () =>
            Navigator.of(context).pop(),
      },
      child: widget.asBottomSheet
          ? Padding(
              padding: EdgeInsets.only(
                bottom: MediaQuery.viewInsetsOf(context).bottom,
              ),
              child: Material(
                color: p.panel,
                shape: RoundedRectangleBorder(
                  borderRadius: const BorderRadius.vertical(
                    top: Radius.circular(18),
                  ),
                  side: BorderSide(color: p.line),
                ),
                clipBehavior: Clip.antiAlias,
                child: ConstrainedBox(
                  constraints: BoxConstraints(
                    maxHeight: MediaQuery.sizeOf(context).height * 0.78,
                  ),
                  child: content,
                ),
              ),
            )
          : Dialog(
              backgroundColor: p.panel,
              insetPadding: const EdgeInsets.symmetric(
                horizontal: 20,
                vertical: 32,
              ),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(14),
                side: BorderSide(color: p.line),
              ),
              child: ConstrainedBox(
                constraints: const BoxConstraints(
                  maxWidth: 560,
                  maxHeight: 480,
                ),
                child: content,
              ),
            ),
    );
  }
}
