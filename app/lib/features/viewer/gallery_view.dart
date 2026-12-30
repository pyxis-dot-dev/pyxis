import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/browser_dialogs.dart';
import 'package:pyxis/features/browser/context_menu.dart';
import 'package:pyxis/features/browser/vault_tree.dart';
import 'package:pyxis/features/viewer/marquee.dart';
import 'package:pyxis/features/viewer/text_editor_screen.dart';

/// Minimum and maximum thumbnail columns across the gallery width when pinching.
const int kMinGalleryColumns = 1;
const int kMaxGalleryColumns = 5;

/// Computes the next gallery column count (`1..5`) for a pinch distance [ratio]
/// (`currentDistance / anchorDistance`), or `null` if the pinch hasn't crossed
/// a step threshold yet.
///
/// Pinching **out** (`ratio >= 1.24`, fingers spreading apart) makes thumbnails
/// larger (fewer columns per row, down to 1).
/// Pinching **in** (`ratio <= 0.80`, fingers moving together) makes thumbnails
/// smaller/denser (more columns per row, up to 5).
int? stepGalleryColumnsForPinch({
  required int currentCols,
  required double ratio,
}) {
  if (ratio >= 1.24 && currentCols > kMinGalleryColumns) {
    return (currentCols - 1).clamp(kMinGalleryColumns, kMaxGalleryColumns);
  }
  if (ratio <= 0.80 && currentCols < kMaxGalleryColumns) {
    return (currentCols + 1).clamp(kMinGalleryColumns, kMaxGalleryColumns);
  }
  return null;
}

/// Default responsive column count (`2..5`) before the user pinches to choose
/// an explicit density.
int defaultGalleryColumns(double maxWidth) {
  return (maxWidth / 172).floor().clamp(2, kMaxGalleryColumns);
}

/// Gallery grid & list view with encrypted in-memory thumbnails, video
/// thumbnail queue integration, pinch-to-zoom density control (`1..5` columns),
/// touch long-press selection, and desktop pointer-drag marquee multi-selection.
class VaultGalleryView extends StatefulWidget {
  const VaultGalleryView({
    super.key,
    required this.app,
    required this.browser,
    required this.items,
    this.onOpenImage,
    this.onOpenVideo,
    this.onOpenAudio,
    this.onOpenArchive,
    this.onOpenDisc,
    this.onOpenPdf,
    this.onOpenText,
  });

  final PyxisAppController app;
  final BrowserController browser;
  final List<BrowserItem> items;
  final void Function(FfiEntryInfo entry)? onOpenImage;
  final void Function(FfiEntryInfo entry)? onOpenVideo;
  final void Function(FfiEntryInfo entry)? onOpenAudio;
  final void Function(FfiEntryInfo entry)? onOpenArchive;
  final void Function(FfiEntryInfo entry)? onOpenDisc;
  final void Function(FfiEntryInfo entry)? onOpenPdf;
  final void Function(FfiEntryInfo entry)? onOpenText;

  @override
  State<VaultGalleryView> createState() => _VaultGalleryViewState();
}

class _VaultGalleryViewState extends State<VaultGalleryView> {
  final GlobalKey _stackKey = GlobalKey();
  final Map<String, GlobalKey> _tileKeys = {};
  final ScrollController _scrollCtrl = ScrollController();
  final Map<String, double> _scrollOffsets = {};
  String _lastFolder = '';

  // Desktop mouse marquee drag state.
  Offset? _dragStart;
  Rect? _marqueeRect;
  Set<String> _marqueeBase = const {};
  bool _marqueeAdditive = false;
  bool _marqueeJustEnded = false;

  // Multi-touch pinch-to-zoom density state (1..5 columns per row).
  final Map<int, Offset> _touchPointers = {};
  double? _pinchAnchorDist;
  double _trackpadScaleAccum = 1.0;
  int _lastResolvedCols = 3;
  int? _densityBadgeCols;
  Timer? _badgeTimer;

  bool get _isPinching => _touchPointers.length >= 2;

  @override
  void initState() {
    super.initState();
    _lastFolder = widget.browser.currentFolder;
    widget.browser.addListener(_onBrowserChanged);
    _scrollCtrl.addListener(_onScroll);
  }

  @override
  void didUpdateWidget(covariant VaultGalleryView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.browser != widget.browser) {
      oldWidget.browser.removeListener(_onBrowserChanged);
      widget.browser.addListener(_onBrowserChanged);
    }
    _syncFolderScroll();
  }

  void _onScroll() {
    if (_scrollCtrl.hasClients) {
      _scrollOffsets[_lastFolder] = _scrollCtrl.offset;
    }
  }

  void _onBrowserChanged() {
    _syncFolderScroll();
  }

  void _syncFolderScroll() {
    final folder = widget.browser.currentFolder;
    if (folder == _lastFolder) return;
    if (_scrollCtrl.hasClients) {
      _scrollOffsets[_lastFolder] = _scrollCtrl.offset;
    }
    _lastFolder = folder;
    final target = _scrollOffsets[folder] ?? 0.0;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !_scrollCtrl.hasClients) return;
      final clamped = target.clamp(
        _scrollCtrl.position.minScrollExtent,
        _scrollCtrl.position.maxScrollExtent,
      );
      _scrollCtrl.jumpTo(clamped);
    });
  }

  @override
  void dispose() {
    widget.browser.removeListener(_onBrowserChanged);
    _scrollCtrl.removeListener(_onScroll);
    _badgeTimer?.cancel();
    _scrollCtrl.dispose();
    super.dispose();
  }

  GlobalKey _keyFor(String selectionKey) {
    return _tileKeys.putIfAbsent(selectionKey, GlobalKey.new);
  }

  void _applyColumns(int nextCols) {
    final clamped = nextCols.clamp(kMinGalleryColumns, kMaxGalleryColumns);
    _lastResolvedCols = clamped;
    widget.browser.setGridColumns(clamped);
    unawaited(HapticFeedback.selectionClick());
    _badgeTimer?.cancel();
    setState(() => _densityBadgeCols = clamped);
    _badgeTimer = Timer(const Duration(milliseconds: 900), () {
      if (mounted) setState(() => _densityBadgeCols = null);
    });
  }

  void _handleCanvasTap() {
    if (_isPinching) return;
    if (_marqueeJustEnded) {
      _marqueeJustEnded = false;
      return;
    }
    if (widget.browser.hasSelection) {
      widget.browser.clearSelection();
    }
  }

  void _handleItemTap(BrowserItem item) {
    if (_isPinching) return;
    if (_marqueeJustEnded) {
      _marqueeJustEnded = false;
      return;
    }
    final keys = HardwareKeyboard.instance.logicalKeysPressed;
    final shift = keys.contains(LogicalKeyboardKey.shiftLeft) ||
        keys.contains(LogicalKeyboardKey.shiftRight);
    final ctrlOrMeta = keys.contains(LogicalKeyboardKey.controlLeft) ||
        keys.contains(LogicalKeyboardKey.controlRight) ||
        keys.contains(LogicalKeyboardKey.metaLeft) ||
        keys.contains(LogicalKeyboardKey.metaRight);

    if (shift) {
      widget.browser.selectRangeTo(item.selectionKey);
      return;
    }
    if (ctrlOrMeta || widget.browser.hasSelection) {
      widget.browser.toggleSelect(item.selectionKey);
      return;
    }
    if (item.isFolder) {
      widget.browser.navigateTo(item.path);
      return;
    }
    final entry = item.entry!;
    if (entry.kind == 'image') {
      widget.onOpenImage?.call(entry);
    } else if (entry.kind == 'video') {
      widget.onOpenVideo?.call(entry);
    } else if (entry.kind == 'audio' && widget.onOpenAudio != null) {
      widget.onOpenAudio!(entry);
    } else if (entry.kind == 'archive' && widget.onOpenArchive != null) {
      widget.onOpenArchive!(entry);
    } else if (entry.kind == 'disc' && widget.onOpenDisc != null) {
      widget.onOpenDisc!(entry);
    } else if (entry.kind == 'pdf' && widget.onOpenPdf != null) {
      widget.onOpenPdf!(entry);
    } else if (entry.kind == 'text' && widget.onOpenText != null) {
      widget.onOpenText!(entry);
    } else {
      widget.browser.toggleSelect(item.selectionKey);
    }
  }

  void _openItemDirect(BrowserItem item) {
    if (item.isFolder) {
      widget.browser.navigateTo(item.path);
      return;
    }
    final entry = item.entry!;
    if (entry.kind == 'image') {
      widget.onOpenImage?.call(entry);
    } else if (entry.kind == 'video') {
      widget.onOpenVideo?.call(entry);
    } else if (entry.kind == 'audio' && widget.onOpenAudio != null) {
      widget.onOpenAudio!(entry);
    } else if (entry.kind == 'archive' && widget.onOpenArchive != null) {
      widget.onOpenArchive!(entry);
    } else if (entry.kind == 'disc' && widget.onOpenDisc != null) {
      widget.onOpenDisc!(entry);
    } else if (entry.kind == 'pdf' && widget.onOpenPdf != null) {
      widget.onOpenPdf!(entry);
    } else if (entry.kind == 'text' && widget.onOpenText != null) {
      widget.onOpenText!(entry);
    }
  }

  void _showItemMenu(BrowserItem item, Offset globalPos) {
    unawaited(
      showVaultItemContextMenu(
        context,
        globalPosition: globalPos,
        app: widget.app,
        browser: widget.browser,
        item: item,
        onOpen: () => _openItemDirect(item),
      ),
    );
  }

  void _showCanvasMenu(Offset globalPos) {
    unawaited(
      showVaultCanvasContextMenu(
        context,
        globalPosition: globalPos,
        app: widget.app,
        browser: widget.browser,
        onNewTextNote: () => unawaited(() async {
          final created = await showNewTextNoteDialog(context, widget.browser);
          if (created != null && mounted) {
            widget.onOpenText?.call(created);
          }
        }()),
        onNewFolder: () =>
            unawaited(showNewFolderDialog(context, widget.browser)),
        onAddFiles: () => unawaited(() async {
          final res = await widget.browser.startAddFiles();
          if (!mounted) return;
          await handlePendingImportResult(context, widget.browser, res);
        }()),
        onAddFolder: () => unawaited(() async {
          final res = await widget.browser.startAddFolder();
          if (!mounted) return;
          await handlePendingImportResult(context, widget.browser, res);
        }()),
      ),
    );
  }

  Map<String, Rect> _measureVisibleBounds() {
    final stackBox = _stackKey.currentContext?.findRenderObject() as RenderBox?;
    if (stackBox == null || !stackBox.hasSize) return const {};
    final bounds = <String, Rect>{};
    for (final item in widget.items) {
      final box = _tileKeys[item.selectionKey]?.currentContext?.findRenderObject()
          as RenderBox?;
      if (box == null || !box.hasSize) continue;
      final topLeft = box.localToGlobal(Offset.zero, ancestor: stackBox);
      bounds[item.selectionKey] = topLeft & box.size;
    }
    return bounds;
  }

  void _onPointerDown(PointerDownEvent event) {
    _marqueeJustEnded = false;
    if (event.kind != PointerDeviceKind.mouse) {
      final wasPinching = _isPinching;
      _touchPointers[event.pointer] = event.localPosition;
      if (_touchPointers.length == 2) {
        final pts = _touchPointers.values.toList();
        _pinchAnchorDist = (pts[0] - pts[1]).distance;
      }
      if (_isPinching != wasPinching) {
        setState(() {});
      }
      return;
    }

    // Only mouse primary button triggers marquee selection (touch keeps scrolling/pinching).
    if ((event.buttons & kPrimaryMouseButton) == 0) {
      return;
    }
    final stackBox = _stackKey.currentContext?.findRenderObject() as RenderBox?;
    if (stackBox == null) return;
    final local = stackBox.globalToLocal(event.position);
    // Do not start rubberband selection when clicking inside the desktop
    // scrollbar gutter on a scrollable grid.
    final canScroll = _scrollCtrl.hasClients &&
        _scrollCtrl.position.maxScrollExtent > 0;
    if (canScroll &&
        isInScrollbarGutter(
          local,
          stackBox.size,
          isRtl: Directionality.of(context) == TextDirection.rtl,
        )) {
      return;
    }
    final keys = HardwareKeyboard.instance.logicalKeysPressed;
    _marqueeAdditive = keys.contains(LogicalKeyboardKey.shiftLeft) ||
        keys.contains(LogicalKeyboardKey.shiftRight) ||
        keys.contains(LogicalKeyboardKey.controlLeft) ||
        keys.contains(LogicalKeyboardKey.controlRight) ||
        keys.contains(LogicalKeyboardKey.metaLeft) ||
        keys.contains(LogicalKeyboardKey.metaRight);
    _marqueeBase = Set<String>.from(widget.browser.selectedKeys);
    _dragStart = local;
  }

  void _onPointerMove(PointerMoveEvent event) {
    if (event.kind != PointerDeviceKind.mouse) {
      if (!_touchPointers.containsKey(event.pointer)) return;
      _touchPointers[event.pointer] = event.localPosition;
      if (_touchPointers.length == 2) {
        final pts = _touchPointers.values.toList();
        final dist = (pts[0] - pts[1]).distance;
        final anchor = _pinchAnchorDist;
        if (anchor != null && anchor > 16.0) {
          final currentCols = widget.browser.gridColumns ?? _lastResolvedCols;
          final nextCols = stepGalleryColumnsForPinch(
            currentCols: currentCols,
            ratio: dist / anchor,
          );
          if (nextCols != null) {
            _pinchAnchorDist = dist;
            _applyColumns(nextCols);
          }
        } else if (dist > 16.0) {
          _pinchAnchorDist = dist;
        }
      }
      return;
    }

    final start = _dragStart;
    if (start == null) return;
    final stackBox = _stackKey.currentContext?.findRenderObject() as RenderBox?;
    if (stackBox == null) return;
    final local = stackBox.globalToLocal(event.position);
    if (_marqueeRect == null && !marqueePassedThreshold(start, local)) {
      return;
    }
    final rect = marqueeRectFromPoints(start, local);
    final bounds = _measureVisibleBounds();
    final hits = intersectingMarqueeKeys(rect, bounds);
    final next = combineMarqueeSelection(
      baseSelection: _marqueeBase,
      hits: hits,
      additive: _marqueeAdditive,
    );
    widget.browser.setSelectionKeys(next);
    setState(() => _marqueeRect = rect);
  }

  void _onPointerUp(PointerEvent event) {
    if (event.kind != PointerDeviceKind.mouse) {
      final wasPinching = _isPinching;
      _touchPointers.remove(event.pointer);
      if (_touchPointers.length < 2) {
        _pinchAnchorDist = null;
      }
      if (_isPinching != wasPinching && mounted) {
        setState(() {});
      }
      return;
    }
    if (_dragStart != null || _marqueeRect != null) {
      final hadMarquee = _marqueeRect != null;
      _dragStart = null;
      if (hadMarquee) {
        _marqueeJustEnded = true;
        WidgetsBinding.instance.addPostFrameCallback((_) {
          _marqueeJustEnded = false;
        });
        setState(() => _marqueeRect = null);
      }
    }
  }

  void _onPointerSignal(PointerSignalEvent event) {
    final currentCols = widget.browser.gridColumns ?? _lastResolvedCols;
    if (event is PointerScaleEvent) {
      _trackpadScaleAccum *= event.scale;
      final next = stepGalleryColumnsForPinch(
        currentCols: currentCols,
        ratio: _trackpadScaleAccum,
      );
      if (next != null) {
        _trackpadScaleAccum = 1.0;
        _applyColumns(next);
      }
    } else if (event is PointerScrollEvent) {
      final keys = HardwareKeyboard.instance.logicalKeysPressed;
      final ctrl = keys.contains(LogicalKeyboardKey.controlLeft) ||
          keys.contains(LogicalKeyboardKey.controlRight) ||
          keys.contains(LogicalKeyboardKey.metaLeft) ||
          keys.contains(LogicalKeyboardKey.metaRight);
      if (ctrl && event.scrollDelta.dy != 0) {
        // Scroll up = zoom in (fewer columns, bigger tiles); scroll down = more columns.
        final delta = event.scrollDelta.dy < 0 ? -1 : 1;
        final next = (currentCols + delta)
            .clamp(kMinGalleryColumns, kMaxGalleryColumns);
        if (next != currentCols) {
          _applyColumns(next);
        }
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    if (widget.browser.viewMode == ViewMode.list) {
      return _buildListView(p);
    }

    return GestureDetector(
      behavior: HitTestBehavior.translucent,
      onTap: _handleCanvasTap,
      onSecondaryTapUp: (d) => _showCanvasMenu(d.globalPosition),
      child: Listener(
        onPointerDown: _onPointerDown,
        onPointerMove: _onPointerMove,
        onPointerUp: _onPointerUp,
        onPointerCancel: _onPointerUp,
        onPointerSignal: _onPointerSignal,
        child: Stack(
          key: _stackKey,
          children: [
            LayoutBuilder(
              builder: (context, constraints) {
                final cols = (widget.browser.gridColumns ??
                        defaultGalleryColumns(constraints.maxWidth))
                    .clamp(kMinGalleryColumns, kMaxGalleryColumns);
                _lastResolvedCols = cols;
                final tileWidth = constraints.maxWidth / cols;
                final compactCaption = cols >= 4 && tileWidth < 110;
                final spacing = cols >= 4 ? 6.0 : (cols == 1 ? 14.0 : 12.0);
                final aspectRatio = cols == 1
                    ? 1.12
                    : (compactCaption ? 1.0 : (cols >= 4 ? 0.92 : 0.86));

                final pad = cols >= 4 ? 8.0 : 14.0;
                return NotificationListener<ScrollNotification>(
                  onNotification: (notification) {
                    if ((notification is ScrollStartNotification ||
                            notification is ScrollUpdateNotification) &&
                        (_dragStart != null || _marqueeRect != null)) {
                      _dragStart = null;
                      if (_marqueeRect != null) {
                        setState(() => _marqueeRect = null);
                      }
                    }
                    return false;
                  },
                  child: CustomScrollView(
                    controller: _scrollCtrl,
                    scrollCacheExtent: const ScrollCacheExtent.pixels(600),
                    physics: _isPinching
                        ? const NeverScrollableScrollPhysics()
                        : null,
                    slivers: [
                      for (final group in _groups()) ...[
                        if (group.month case final month?)
                          SliverPadding(
                            padding: EdgeInsets.fromLTRB(pad + 2, pad, pad, 0),
                            sliver: SliverToBoxAdapter(
                              child: Text(
                                month,
                                style: const TextStyle(
                                  fontSize: 15,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ),
                          ),
                        SliverPadding(
                          padding: EdgeInsets.fromLTRB(pad, pad, pad + 6, pad),
                          sliver: SliverGrid.builder(
                            gridDelegate:
                                SliverGridDelegateWithFixedCrossAxisCount(
                                  crossAxisCount: cols,
                                  crossAxisSpacing: spacing,
                                  mainAxisSpacing: spacing,
                                  childAspectRatio: aspectRatio,
                                ),
                            itemCount: group.items.length,
                            itemBuilder: (context, idx) =>
                                _buildTile(group.items[idx], compactCaption),
                          ),
                        ),
                      ],
                    ],
                  ),
                );
              },
            ),
            if (_marqueeRect != null) MarqueeOverlay(rect: _marqueeRect!),
            if (_densityBadgeCols != null)
              Positioned(
                top: 12,
                left: 0,
                right: 0,
                child: IgnorePointer(
                  child: Center(
                    child: Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 14,
                        vertical: 6,
                      ),
                      decoration: BoxDecoration(
                        color: p.panel2.withValues(alpha: 0.92),
                        borderRadius: BorderRadius.circular(20),
                        border: Border.all(color: p.line),
                      ),
                      child: Text(
                        '$_densityBadgeCols per row',
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }

  List<({String? month, List<BrowserItem> items})> _groups() =>
      widget.browser.showsMonths
      ? groupByMonth(widget.items)
      : [(month: null, items: widget.items)];

  Widget _buildTile(BrowserItem item, bool compact) => _GalleryTile(
    key: _keyFor(item.selectionKey),
    app: widget.app,
    item: item,
    selected: widget.browser.selectedKeys.contains(item.selectionKey),
    compact: compact,
    onTap: () => _handleItemTap(item),
    onLongPress: () {
      unawaited(HapticFeedback.selectionClick());
      widget.browser.toggleSelect(item.selectionKey);
    },
    onSecondaryTapUp: (d) => _showItemMenu(item, d.globalPosition),
    onToggleCheckbox: () => widget.browser.toggleSelect(item.selectionKey),
  );

  Widget _buildListView(PyxisPalette p) {
    return GestureDetector(
      behavior: HitTestBehavior.translucent,
      onTap: _handleCanvasTap,
      onSecondaryTapUp: (d) => _showCanvasMenu(d.globalPosition),
      child: ListView.separated(
        controller: _scrollCtrl,
        itemCount: widget.items.length,
        separatorBuilder: (_, _) => const Divider(height: 1),
        itemBuilder: (context, idx) {
          final item = widget.items[idx];
          final selected =
              widget.browser.selectedKeys.contains(item.selectionKey);
          return GestureDetector(
            onSecondaryTapUp: (d) => _showItemMenu(item, d.globalPosition),
            child: ListTile(
              selected: selected,
              selectedTileColor: p.accent.withValues(alpha: 0.14),
              leading: SizedBox(
                width: 40,
                height: 40,
                child: _TileThumb(app: widget.app, item: item, compact: true),
              ),
              title: Text(item.name, overflow: TextOverflow.ellipsis),
              subtitle: item.isFolder
                  ? Text(plural(item.fileCount, 'file'))
                  : Text(
                      '${formatSize(item.entry!.size.toInt())}'
                      '${item.date == null ? '' : ' · ${item.date}'}'
                      '${item.entry!.tags.isNotEmpty ? ' · ${item.entry!.tags.join(', ')}' : ''}',
                      style: TextStyle(
                        color: p.muted,
                        fontSize: 12,
                      ),
                    ),
              trailing: Checkbox(
                value: selected,
                onChanged: (_) =>
                    widget.browser.toggleSelect(item.selectionKey),
              ),
              onTap: () => _handleItemTap(item),
              onLongPress: () => widget.browser.toggleSelect(item.selectionKey),
            ),
          );
        },
      ),
    );
  }
}

class _GalleryTile extends StatelessWidget {
  const _GalleryTile({
    super.key,
    required this.app,
    required this.item,
    required this.selected,
    required this.compact,
    required this.onTap,
    required this.onLongPress,
    required this.onSecondaryTapUp,
    required this.onToggleCheckbox,
  });

  final PyxisAppController app;
  final BrowserItem item;
  final bool selected;
  final bool compact;
  final VoidCallback onTap;
  final VoidCallback onLongPress;
  final GestureTapUpCallback onSecondaryTapUp;
  final VoidCallback onToggleCheckbox;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final radius = compact ? 6.0 : 10.0;
    return GestureDetector(
      onSecondaryTapUp: onSecondaryTapUp,
      child: Material(
      color: selected
          ? p.accent.withValues(alpha: 0.16)
          : p.panel,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(radius),
        side: BorderSide(
          color: selected ? p.accent : p.line,
          width: selected ? 1.8 : 1,
        ),
      ),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        onLongPress: onLongPress,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Expanded(
              child: Stack(
                fit: StackFit.expand,
                children: [
                  _TileThumb(
                    app: app,
                    item: item,
                    compact: compact,
                    enableHero: true,
                  ),
                  if (!item.isFolder && item.entry!.kind == 'video')
                    Positioned(
                      right: compact ? 4 : 6,
                      bottom: compact ? 4 : 6,
                      child: Container(
                        padding: EdgeInsets.symmetric(
                          horizontal: compact ? 4 : 6,
                          vertical: compact ? 2 : 3,
                        ),
                        decoration: BoxDecoration(
                          color: p.overlay,
                          borderRadius: BorderRadius.circular(5),
                        ),
                        child: PyxisIcon('play', size: compact ? 10 : 12),
                      ),
                    ),
                  if (!item.isFolder &&
                      (item.entry!.kind == 'pdf' ||
                          item.entry!.kind == 'text' ||
                          item.entry!.kind == 'audio'))
                    Positioned(
                      right: compact ? 4 : 6,
                      bottom: compact ? 4 : 6,
                      child: Container(
                        padding: EdgeInsets.symmetric(
                          horizontal: compact ? 4 : 6,
                          vertical: compact ? 1 : 2,
                        ),
                        decoration: BoxDecoration(
                          color: p.overlay,
                          borderRadius: BorderRadius.circular(5),
                        ),
                        child: Text(
                          item.entry!.kind == 'pdf'
                              ? 'PDF'
                              : item.entry!.kind == 'audio'
                                  ? audioFileBadge(item.entry!.name)
                                  : textFileBadge(item.entry!.name),
                          style: TextStyle(
                            fontSize: compact ? 9 : 10,
                            fontWeight: FontWeight.w700,
                            color: p.text,
                          ),
                        ),
                      ),
                    ),
                  if (!compact || selected)
                    Positioned(
                      top: compact ? 4 : 6,
                      left: compact ? 4 : 6,
                      child: GestureDetector(
                        onTap: onToggleCheckbox,
                        child: Container(
                          width: compact ? 18 : 22,
                          height: compact ? 18 : 22,
                          decoration: BoxDecoration(
                            color: selected ? p.accent : p.overlay,
                            borderRadius: BorderRadius.circular(5),
                            border: Border.all(
                              color: selected ? p.accent : p.line,
                            ),
                          ),
                          child: selected
                              ? Center(
                                  child: PyxisIcon(
                                    'check-dark',
                                    size: compact ? 11 : 13,
                                    color: p.onAccent,
                                  ),
                                )
                              : null,
                        ),
                      ),
                    ),
                  if (compact && item.isFolder)
                    Positioned(
                      left: 0,
                      right: 0,
                      bottom: 0,
                      child: Container(
                        color: p.overlay,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 4,
                          vertical: 2,
                        ),
                        child: Text(
                          item.name,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 10,
                            fontWeight: FontWeight.w500,
                          ),
                        ),
                      ),
                    ),
                ],
              ),
            ),
            if (!compact)
              Padding(
                padding: const EdgeInsets.fromLTRB(8, 6, 8, 7),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      item.name,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w500,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      item.isFolder
                          ? plural(item.fileCount, 'file')
                          : formatSize(item.entry!.size.toInt()),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 11,
                        color: p.muted,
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
  }
}

class _TileThumb extends StatelessWidget {
  const _TileThumb({
    required this.app,
    required this.item,
    this.compact = false,
    this.enableHero = false,
  });

  final PyxisAppController app;
  final BrowserItem item;
  final bool compact;
  final bool enableHero;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final iconSize = compact ? 20.0 : 34.0;
    if (item.isFolder) {
      return Container(
        color: p.panel2,
        alignment: Alignment.center,
        child: PyxisIcon(
          'folder-fill',
          size: iconSize,
          color: p.accent,
        ),
      );
    }

    final entry = item.entry!;
    final media = app.mediaSession;
    final canThumb = media != null &&
        (entry.kind == 'image' || entry.kind == 'video' || entry.kind == 'pdf');

    if (!canThumb) {
      final isAudio = entry.kind == 'audio';
      final isArchive = entry.kind == 'archive';
      final isDisc = entry.kind == 'disc';
      final isPdf = entry.kind == 'pdf';
      final isText = entry.kind == 'text';
      return Container(
        color: p.panel2,
        alignment: Alignment.center,
        child: PyxisIcon(
          entry.kind == 'video'
              ? 'film'
              : entry.kind == 'image'
                  ? 'image'
                  : isAudio
                      ? 'music'
                      : isArchive
                          ? 'archive'
                          : isDisc
                          ? 'disc'
                          : isPdf
                              ? 'file-pdf'
                              : isText
                                  ? 'file-text'
                                  : 'file',
          size: iconSize,
          color: (isAudio || isArchive || isDisc || isPdf || isText)
              ? p.accent
              : p.muted,
        ),
      );
    }

    final imageWidget = Image(
      image: media.thumbnailProvider(
        entry.id,
        cacheBuster: app.thumbVersion(entry.id),
      ),
      fit: BoxFit.cover,
      gaplessPlayback: true,
      frameBuilder: (context, child, frame, wasSynchronouslyLoaded) {
        if (wasSynchronouslyLoaded) return child;
        return AnimatedOpacity(
          opacity: frame == null ? 0.0 : 1.0,
          duration: const Duration(milliseconds: 140),
          curve: Curves.easeOut,
          child: child,
        );
      },
      errorBuilder: (context, error, stack) {
        // A vault in another app would have to download the videos for that.
        if (entry.kind == 'video' && !(app.vaultInfo?.remote ?? false)) {
          media.videoThumbs.enqueue(entry.id);
        }
        if (entry.kind == 'image') {
          media.onPicturePreviewFailed(entry.id, error);
        }
        return Container(
          color: p.panel2,
          alignment: Alignment.center,
          child: PyxisIcon(
            entry.kind == 'video'
                ? 'film'
                : entry.kind == 'pdf'
                    ? 'file-pdf'
                    : 'image',
            size: iconSize,
            color: entry.kind == 'pdf' ? p.accent : p.muted,
          ),
        );
      },
    );

    if (enableHero && entry.kind == 'image') {
      return Hero(
        tag: 'pyxis-entry-${entry.id}',
        child: imageWidget,
      );
    }
    return imageWidget;
  }
}
