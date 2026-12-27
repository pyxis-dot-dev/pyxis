import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_tree.dart';
import 'package:pyxis/tv/tv_models.dart';
import 'package:pyxis/tv/tv_theme.dart';

enum _TvNavSection { files, tags, search }

/// Strictly read-only 10-foot media browser for Android TV.
///
/// Intentionally omits every mutation or export control (no Add, Import,
/// Rename, Move, Delete, Edit Tags, Export, Save to device, Create Archive,
/// Text Editor, Rekey, or Merge).
class TvBrowserScreen extends StatefulWidget {
  const TvBrowserScreen({
    super.key,
    required this.app,
    required this.browser,
    required this.onOpenVideo,
    required this.onOpenPhoto,
    required this.onOpenAudio,
    required this.onOpenSettings,
    required this.onLock,
    this.source,
    this.onRefreshRemote,
    this.syncStatus,
  });

  final PyxisAppController app;
  final BrowserController browser;
  final ValueChanged<FfiEntryInfo> onOpenVideo;
  final ValueChanged<FfiEntryInfo> onOpenPhoto;
  final ValueChanged<FfiEntryInfo> onOpenAudio;
  final VoidCallback onOpenSettings;
  final VoidCallback onLock;
  final TvVaultSource? source;
  final Future<void> Function()? onRefreshRemote;
  final FfiSyncStatus? syncStatus;

  @override
  State<TvBrowserScreen> createState() => _TvBrowserScreenState();
}

class _TvBrowserScreenState extends State<TvBrowserScreen> {
  final TextEditingController _searchCtrl = TextEditingController();
  _TvNavSection _section = _TvNavSection.files;
  bool _railExpanded = true;
  bool _refreshing = false;
  FfiSyncStatus? _loadedSyncStatus;
  String? _infoNotice;
  bool _lockOnBackArmed = false;
  bool _lockArmDebounce = false;
  Timer? _lockArmResetTimer;
  Timer? _lockArmDebounceTimer;
  Timer? _backDedupeTimer;
  bool _backDedupeActive = false;

  FfiSyncStatus? get _effectiveSyncStatus =>
      widget.syncStatus ?? _loadedSyncStatus;

  bool get _isRemote => widget.source?.isRemote ?? false;

  @override
  void initState() {
    super.initState();
    unawaited(_loadSyncStatus());
  }

  @override
  void dispose() {
    _lockArmResetTimer?.cancel();
    _lockArmDebounceTimer?.cancel();
    _backDedupeTimer?.cancel();
    _searchCtrl.dispose();
    super.dispose();
  }

  void _disarmBackLock() {
    _lockArmResetTimer?.cancel();
    _lockArmDebounceTimer?.cancel();
    _lockOnBackArmed = false;
    _lockArmDebounce = false;
  }

  Future<void> _loadSyncStatus() async {
    if (widget.syncStatus != null) return;
    try {
      final status = await widget.app.backend.syncStatus();
      if (mounted) setState(() => _loadedSyncStatus = status);
    } catch (_) {
      // Non-fatal: sync status is informational on TV.
    }
  }

  Future<void> _refreshRemote() async {
    if (_refreshing) return;
    setState(() {
      _refreshing = true;
      _infoNotice = null;
    });
    try {
      if (widget.onRefreshRemote != null) {
        await widget.onRefreshRemote!();
      }
      await widget.app.refreshVault();
      await _loadSyncStatus();
      if (mounted) {
        setState(() => _infoNotice = 'Checked remote vault for changes.');
      }
    } finally {
      if (mounted) setState(() => _refreshing = false);
    }
  }

  void _cycleSort() {
    final next = switch (widget.browser.sortKey) {
      SortKey.name => SortKey.size,
      SortKey.size => SortKey.type,
      SortKey.type => SortKey.name,
    };
    widget.browser.setSort(next, dir: SortDir.asc);
  }

  String _sortLabel(SortKey key) => switch (key) {
    SortKey.name => 'Sort: Name',
    SortKey.size => 'Sort: Size',
    SortKey.type => 'Sort: Type',
  };

  void _openItem(BrowserItem item) {
    _disarmBackLock();
    widget.app.autoLock.recordActivity();
    if (item.isFolder) {
      widget.browser.navigateTo(item.path);
      return;
    }
    final entry = item.entry!;
    switch (entry.kind) {
      case 'video':
        widget.onOpenVideo(entry);
      case 'image':
        widget.onOpenPhoto(entry);
      case 'audio':
        widget.onOpenAudio(entry);
      default:
        setState(() {
          _infoNotice =
              '"${item.name}" (${entry.kind}) cannot be opened on Android TV.';
        });
    }
  }

  void _handleBack() {
    if (_backDedupeActive) return;
    _backDedupeActive = true;
    _backDedupeTimer?.cancel();
    _backDedupeTimer = Timer(const Duration(milliseconds: 80), () {
      _backDedupeActive = false;
    });

    if (_section != _TvNavSection.files ||
        widget.browser.searchQuery.isNotEmpty ||
        widget.browser.activeTags.isNotEmpty) {
      _disarmBackLock();
      _searchCtrl.clear();
      widget.browser.clearFilters();
      setState(() => _section = _TvNavSection.files);
      return;
    }
    if (widget.browser.currentFolder.isNotEmpty) {
      _disarmBackLock();
      widget.browser.goUp();
      return;
    }
    // Require a deliberate second Back press at the vault root so exiting a
    // video or accidentally double-tapping Back never locks you out.
    if (_lockOnBackArmed) {
      if (_lockArmDebounce) return;
      _disarmBackLock();
      widget.onLock();
      return;
    }
    _lockOnBackArmed = true;
    _lockArmDebounce = true;
    _lockArmDebounceTimer?.cancel();
    _lockArmDebounceTimer = Timer(const Duration(milliseconds: 350), () {
      _lockArmDebounce = false;
    });
    _lockArmResetTimer?.cancel();
    _lockArmResetTimer = Timer(const Duration(milliseconds: 2500), () {
      if (!mounted) return;
      setState(() {
        _lockOnBackArmed = false;
        if (_infoNotice ==
            'Press Back again to lock vault (or select Lock in the sidebar).') {
          _infoNotice = null;
        }
      });
    });
    setState(() {
      _infoNotice =
          'Press Back again to lock vault (or select Lock in the sidebar).';
    });
  }

  bool _hasSyncIssues(FfiSyncStatus? s) {
    if (s == null) return false;
    return s.unread > BigInt.zero ||
        s.others > BigInt.zero ||
        s.missing.isNotEmpty;
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return ListenableBuilder(
      listenable: Listenable.merge([widget.app, widget.browser]),
      builder: (context, _) {
        final browser = widget.browser;
        final items = browser.visibleItems;
        final showUpCard =
            browser.currentFolder.isNotEmpty &&
            browser.searchQuery.isEmpty &&
            browser.activeTags.isEmpty;
        final totalGridCount = items.length + (showUpCard ? 1 : 0);
        final crumbs = breadcrumbsOf(browser.currentFolder);
        final sync = _effectiveSyncStatus;

        return PopScope(
          canPop: false,
          onPopInvokedWithResult: (didPop, _) {
            if (!didPop) _handleBack();
          },
          child: Focus(
            canRequestFocus: false,
            skipTraversal: true,
            onKeyEvent: (_, event) {
              if (event is KeyDownEvent && isTvBackKey(event.logicalKey)) {
                _handleBack();
                return KeyEventResult.handled;
              }
              return KeyEventResult.ignored;
            },
            child: TvOverscanScaffold(
            body: Row(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _buildNavRail(p),
                const SizedBox(width: 24),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      _buildTopBar(p, crumbs, browser),
                      if (_hasSyncIssues(sync)) ...[
                        const SizedBox(height: 12),
                        _buildSyncBanner(p, sync!),
                      ],
                      if (_infoNotice != null) ...[
                        const SizedBox(height: 10),
                        Container(
                          width: double.infinity,
                          padding: const EdgeInsets.symmetric(
                            horizontal: 14,
                            vertical: 10,
                          ),
                          decoration: BoxDecoration(
                            color: p.panel2,
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(color: p.line),
                          ),
                          child: Text(
                            _infoNotice!,
                            style: TextStyle(color: p.text, fontSize: 14),
                          ),
                        ),
                      ],
                      if (_section == _TvNavSection.search) ...[
                        const SizedBox(height: 14),
                        _buildSearchBar(p, browser),
                      ],
                      if (_section == _TvNavSection.tags) ...[
                        const SizedBox(height: 14),
                        _buildTagsBar(p, browser),
                      ],
                      const SizedBox(height: 16),
                      Expanded(
                        child: totalGridCount == 0
                            ? _buildEmptyState(p)
                            : GridView.builder(
                                gridDelegate:
                                    const SliverGridDelegateWithFixedCrossAxisCount(
                                      crossAxisCount: 4,
                                      crossAxisSpacing: 16,
                                      mainAxisSpacing: 16,
                                      childAspectRatio: 1.12,
                                    ),
                                itemCount: totalGridCount,
                                itemBuilder: (context, index) {
                                  if (showUpCard && index == 0) {
                                    return _UpFolderCard(
                                      onActivate: browser.goUp,
                                    );
                                  }
                                  final item =
                                      items[showUpCard ? index - 1 : index];
                                  return _TvMediaGridCard(
                                    app: widget.app,
                                    item: item,
                                    autofocus: index == 0,
                                    onActivate: () => _openItem(item),
                                  );
                                },
                              ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
        );
      },
    );
  }

  Widget _buildNavRail(PyxisPalette p) {
    final width = _railExpanded ? 228.0 : 76.0;
    return AnimatedContainer(
      duration: const Duration(milliseconds: 160),
      width: width,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: p.panel,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: p.line),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          TvFocusableCard(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            semanticLabel: _railExpanded
                ? 'Collapse navigation rail'
                : 'Expand navigation rail',
            onActivate: () => setState(() => _railExpanded = !_railExpanded),
            child: Row(
              mainAxisAlignment: _railExpanded
                  ? MainAxisAlignment.spaceBetween
                  : MainAxisAlignment.center,
              children: [
                if (_railExpanded)
                  Text(
                    'Pyxis TV',
                    style: TextStyle(
                      color: p.text,
                      fontWeight: FontWeight.w700,
                      fontSize: 16,
                    ),
                  ),
                PyxisIcon('panel-left', size: 18, color: p.muted),
              ],
            ),
          ),
          const SizedBox(height: 14),
          _RailNavItem(
            icon: 'folder',
            label: 'All Files',
            expanded: _railExpanded,
            selected: _section == _TvNavSection.files,
            onActivate: () {
              _searchCtrl.clear();
              widget.browser.clearFilters();
              setState(() => _section = _TvNavSection.files);
            },
          ),
          const SizedBox(height: 8),
          _RailNavItem(
            icon: 'tags',
            label: 'Tags',
            expanded: _railExpanded,
            selected: _section == _TvNavSection.tags,
            onActivate: () => setState(() => _section = _TvNavSection.tags),
          ),
          const SizedBox(height: 8),
          _RailNavItem(
            icon: 'search',
            label: 'Search',
            expanded: _railExpanded,
            selected: _section == _TvNavSection.search,
            onActivate: () => setState(() => _section = _TvNavSection.search),
          ),
          if (_isRemote) ...[
            const SizedBox(height: 8),
            _RailNavItem(
              icon: 'refresh-cw',
              label: _refreshing ? 'Checking…' : 'Look for changes',
              expanded: _railExpanded,
              selected: false,
              onActivate: _refreshing ? null : () => unawaited(_refreshRemote()),
            ),
          ],
          const Spacer(),
          _RailNavItem(
            icon: 'settings',
            label: 'Settings',
            expanded: _railExpanded,
            selected: false,
            onActivate: widget.onOpenSettings,
          ),
          const SizedBox(height: 8),
          _RailNavItem(
            icon: 'lock',
            label: 'Lock',
            expanded: _railExpanded,
            selected: false,
            danger: true,
            onActivate: widget.onLock,
          ),
        ],
      ),
    );
  }

  Widget _buildTopBar(
    PyxisPalette p,
    List<({String label, String path})> crumbs,
    BrowserController browser,
  ) {
    return Row(
      children: [
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Flexible(
                    child: Text(
                      widget.source?.displayName ?? 'Vault',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        color: p.text,
                        fontSize: 24,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ),
                  const SizedBox(width: 10),
                  TvBadge(
                    label: 'Read-only',
                    color: p.panel2,
                    textColor: p.muted,
                  ),
                  if (widget.source != null) ...[
                    const SizedBox(width: 8),
                    TvBadge(
                      label: widget.source!.badgeLabel,
                      color: p.accent.withValues(alpha: 0.16),
                      textColor: p.accent,
                    ),
                  ],
                ],
              ),
              const SizedBox(height: 8),
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Row(
                  children: [
                    for (var i = 0; i < crumbs.length; i++) ...[
                      if (i > 0)
                        Padding(
                          padding: const EdgeInsets.symmetric(horizontal: 6),
                          child: PyxisIcon(
                            'chevron-right',
                            size: 14,
                            color: p.muted,
                          ),
                        ),
                      TvFocusableCard(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 10,
                          vertical: 5,
                        ),
                        borderRadius: 8,
                        selected: i == crumbs.length - 1,
                        onActivate: () => browser.navigateTo(crumbs[i].path),
                        child: Text(
                          crumbs[i].label,
                          style: TextStyle(
                            color: i == crumbs.length - 1 ? p.text : p.muted,
                            fontSize: 14,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ],
          ),
        ),
        const SizedBox(width: 12),
        TvActionButton(
          label: _sortLabel(browser.sortKey),
          icon: 'arrow-up-down',
          compact: true,
          onPressed: _cycleSort,
        ),
      ],
    );
  }

  Widget _buildSyncBanner(PyxisPalette p, FfiSyncStatus sync) {
    final parts = <String>[];
    if (sync.others > BigInt.zero) {
      parts.add('${sync.others} unmerged device state(s)');
    }
    if (sync.unread > BigInt.zero) {
      parts.add('${sync.unread} unread root(s)');
    }
    if (sync.missing.isNotEmpty) {
      parts.add('${plural(sync.missing.length, 'file')} missing pack data');
    }
    return Container(
      key: const Key('tv_sync_status_banner'),
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
      decoration: BoxDecoration(
        color: p.warning.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: p.warning.withValues(alpha: 0.55)),
      ),
      child: Text(
        'Sync notice (read-only): ${parts.join(' · ')}. Open this vault on a '
        'desktop or phone to finish merging changes.',
        style: TextStyle(
          color: p.warning,
          fontSize: 14,
          fontWeight: FontWeight.w600,
        ),
      ),
    );
  }

  Widget _buildSearchBar(PyxisPalette p, BrowserController browser) {
    return Row(
      children: [
        Expanded(
          child: TvTextField(
            fieldKey: const Key('tv_browser_search_field'),
            controller: _searchCtrl,
            onChanged: browser.setSearch,
            labelText: 'Search files by name',
            hintText: 'Press OK to type part of a filename…',
          ),
        ),
        const SizedBox(width: 12),
        TvActionButton(
          label: 'Clear',
          compact: true,
          onPressed: () {
            _searchCtrl.clear();
            browser.setSearch('');
          },
        ),
      ],
    );
  }

  Widget _buildTagsBar(PyxisPalette p, BrowserController browser) {
    final tags = browser.entryList.tags;
    if (tags.isEmpty) {
      return Text(
        'No tags in this vault.',
        style: TextStyle(color: p.muted, fontSize: 15),
      );
    }
    return Wrap(
      spacing: 10,
      runSpacing: 10,
      children: [
        for (final tag in tags)
          TvActionButton(
            label: '${tag.name} (${tag.count})',
            compact: true,
            selected: browser.activeTags.contains(tag.name),
            onPressed: () => browser.toggleTagFilter(tag.name),
          ),
        if (browser.activeTags.isNotEmpty)
          TvActionButton(
            label: 'Clear tags',
            compact: true,
            onPressed: browser.clearTagFilters,
          ),
      ],
    );
  }

  Widget _buildEmptyState(PyxisPalette p) {
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          PyxisIcon('folder', size: 42, color: p.muted),
          const SizedBox(height: 12),
          Text(
            'Nothing matches this view.',
            style: TextStyle(color: p.muted, fontSize: 18),
          ),
        ],
      ),
    );
  }
}

class _RailNavItem extends StatelessWidget {
  const _RailNavItem({
    required this.icon,
    required this.label,
    required this.expanded,
    required this.selected,
    required this.onActivate,
    this.danger = false,
  });

  final String icon;
  final String label;
  final bool expanded;
  final bool selected;
  final VoidCallback? onActivate;
  final bool danger;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final fg = danger
        ? p.danger
        : (selected ? p.accent : p.text);
    return TvFocusableCard(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 12),
      borderRadius: 10,
      selected: selected,
      enabled: onActivate != null,
      semanticLabel: label,
      onActivate: onActivate,
      child: Row(
        mainAxisAlignment: expanded
            ? MainAxisAlignment.start
            : MainAxisAlignment.center,
        children: [
          PyxisIcon(icon, size: 18, color: fg),
          if (expanded) ...[
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                label,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  color: fg,
                  fontSize: 15,
                  fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _UpFolderCard extends StatelessWidget {
  const _UpFolderCard({required this.onActivate});

  final VoidCallback onActivate;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return TvFocusableCard(
      semanticLabel: 'Up one folder',
      onActivate: onActivate,
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          PyxisIcon('folder-up', size: 36, color: p.accent),
          const SizedBox(height: 12),
          Text(
            'Up one folder',
            textAlign: TextAlign.center,
            style: TextStyle(
              color: p.text,
              fontSize: 16,
              fontWeight: FontWeight.w600,
            ),
          ),
        ],
      ),
    );
  }
}

class _TvMediaGridCard extends StatelessWidget {
  const _TvMediaGridCard({
    required this.app,
    required this.item,
    required this.onActivate,
    this.autofocus = false,
  });

  final PyxisAppController app;
  final BrowserItem item;
  final VoidCallback onActivate;
  final bool autofocus;

  String _iconForKind(String kind) => switch (kind) {
    'video' => 'film',
    'image' => 'image',
    'audio' => 'music',
    'pdf' => 'file-pdf',
    'text' => 'file-text',
    'archive' => 'archive',
    'disc' => 'disc',
    _ => 'file',
  };

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    if (item.isFolder) {
      return TvFocusableCard(
        autofocus: autofocus,
        padding: const EdgeInsets.all(10),
        semanticLabel: 'Folder ${item.name}',
        onActivate: onActivate,
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            PyxisIcon('folder-fill', size: 40, color: p.accent),
            const SizedBox(height: 12),
            Text(
              item.name,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              textAlign: TextAlign.center,
              style: TextStyle(
                color: p.text,
                fontSize: 16,
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 4),
            Text(
              plural(item.fileCount, 'file'),
              style: TextStyle(color: p.muted, fontSize: 12),
            ),
          ],
        ),
      );
    }

    final entry = item.entry!;
    final media = app.mediaSession;
    final showThumb =
        media != null && (entry.kind == 'image' || entry.kind == 'video');

    return TvFocusableCard(
      autofocus: autofocus,
      padding: const EdgeInsets.all(10),
      semanticLabel: '${item.name} ${entry.kind}',
      onActivate: onActivate,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Expanded(
            child: ClipRRect(
              borderRadius: BorderRadius.circular(8),
              child: Container(
                color: p.bg,
                alignment: Alignment.center,
                child: showThumb
                    ? Image(
                        image: media.thumbnailProvider(
                          entry.id,
                          cacheBuster: app.thumbVersion(entry.id),
                        ),
                        fit: BoxFit.cover,
                        width: double.infinity,
                        height: double.infinity,
                        errorBuilder: (_, _, _) => PyxisIcon(
                          _iconForKind(entry.kind),
                          size: 34,
                          color: p.muted,
                        ),
                      )
                    : PyxisIcon(
                        _iconForKind(entry.kind),
                        size: 36,
                        color: p.accent,
                      ),
              ),
            ),
          ),
          const SizedBox(height: 8),
          Text(
            item.name,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              color: p.text,
              fontSize: 14,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 2),
          Row(
            children: [
              Text(
                formatSize(entry.size.toInt()),
                style: TextStyle(color: p.muted, fontSize: 12),
              ),
              const Spacer(),
              Text(
                entry.kind.toUpperCase(),
                style: TextStyle(
                  color: p.accent,
                  fontSize: 11,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
