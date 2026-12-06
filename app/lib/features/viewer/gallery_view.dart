import 'dart:math' as math;

import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_tree.dart';
import 'package:pyxis/features/viewer/marquee.dart';

/// Gallery grid & list view with encrypted in-memory thumbnails, video
/// thumbnail queue integration, touch long-press selection, and desktop
/// pointer-drag marquee (rubberband) multi-selection.
class VaultGalleryView extends StatefulWidget {
  const VaultGalleryView({
    super.key,
    required this.app,
    required this.browser,
    required this.items,
    this.onOpenImage,
    this.onOpenVideo,
  });

  final PyxisAppController app;
  final BrowserController browser;
  final List<BrowserItem> items;
  final void Function(FfiEntryInfo entry)? onOpenImage;
  final void Function(FfiEntryInfo entry)? onOpenVideo;

  @override
  State<VaultGalleryView> createState() => _VaultGalleryViewState();
}

class _VaultGalleryViewState extends State<VaultGalleryView> {
  final GlobalKey _stackKey = GlobalKey();
  final Map<String, GlobalKey> _tileKeys = {};

  Offset? _dragStart;
  Rect? _marqueeRect;
  Set<String> _marqueeBase = const {};
  bool _marqueeAdditive = false;

  GlobalKey _keyFor(String selectionKey) {
    return _tileKeys.putIfAbsent(selectionKey, GlobalKey.new);
  }

  void _handleItemTap(BrowserItem item) {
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
    } else {
      widget.browser.toggleSelect(item.selectionKey);
    }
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
    // Only mouse primary button triggers marquee selection (touch keeps scrolling).
    if (event.kind != PointerDeviceKind.mouse ||
        (event.buttons & kPrimaryMouseButton) == 0) {
      return;
    }
    final stackBox = _stackKey.currentContext?.findRenderObject() as RenderBox?;
    if (stackBox == null) return;
    final local = stackBox.globalToLocal(event.position);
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
    final start = _dragStart;
    if (start == null || event.kind != PointerDeviceKind.mouse) return;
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
    if (_dragStart != null || _marqueeRect != null) {
      _dragStart = null;
      if (_marqueeRect != null) {
        setState(() => _marqueeRect = null);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    if (widget.browser.viewMode == ViewMode.list) {
      return _buildListView();
    }

    return Listener(
      onPointerDown: _onPointerDown,
      onPointerMove: _onPointerMove,
      onPointerUp: _onPointerUp,
      onPointerCancel: _onPointerUp,
      child: Stack(
        key: _stackKey,
        children: [
          LayoutBuilder(
            builder: (context, constraints) {
              final cols = math.max(2, (constraints.maxWidth / 172).floor());
              return GridView.builder(
                padding: const EdgeInsets.all(14),
                scrollCacheExtent: const ScrollCacheExtent.pixels(600),
                gridDelegate: SliverGridDelegateWithFixedCrossAxisCount(
                  crossAxisCount: cols,
                  crossAxisSpacing: 12,
                  mainAxisSpacing: 12,
                  childAspectRatio: 0.86,
                ),
                itemCount: widget.items.length,
                itemBuilder: (context, idx) {
                  final item = widget.items[idx];
                  final selected =
                      widget.browser.selectedKeys.contains(item.selectionKey);
                  return _GalleryTile(
                    key: _keyFor(item.selectionKey),
                    app: widget.app,
                    item: item,
                    selected: selected,
                    onTap: () => _handleItemTap(item),
                    onLongPress: () =>
                        widget.browser.toggleSelect(item.selectionKey),
                    onToggleCheckbox: () =>
                        widget.browser.toggleSelect(item.selectionKey),
                  );
                },
              );
            },
          ),
          if (_marqueeRect != null) MarqueeOverlay(rect: _marqueeRect!),
        ],
      ),
    );
  }

  Widget _buildListView() {
    return ListView.separated(
      itemCount: widget.items.length,
      separatorBuilder: (_, _) => const Divider(height: 1),
      itemBuilder: (context, idx) {
        final item = widget.items[idx];
        final selected =
            widget.browser.selectedKeys.contains(item.selectionKey);
        return ListTile(
          selected: selected,
          selectedTileColor: PyxisColors.accent.withValues(alpha: 0.14),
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
                  '${item.entry!.tags.isNotEmpty ? ' · ${item.entry!.tags.join(', ')}' : ''}',
                  style: const TextStyle(color: PyxisColors.muted, fontSize: 12),
                ),
          trailing: Checkbox(
            value: selected,
            onChanged: (_) => widget.browser.toggleSelect(item.selectionKey),
          ),
          onTap: () => _handleItemTap(item),
          onLongPress: () => widget.browser.toggleSelect(item.selectionKey),
        );
      },
    );
  }
}

class _GalleryTile extends StatelessWidget {
  const _GalleryTile({
    super.key,
    required this.app,
    required this.item,
    required this.selected,
    required this.onTap,
    required this.onLongPress,
    required this.onToggleCheckbox,
  });

  final PyxisAppController app;
  final BrowserItem item;
  final bool selected;
  final VoidCallback onTap;
  final VoidCallback onLongPress;
  final VoidCallback onToggleCheckbox;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: selected
          ? PyxisColors.accent.withValues(alpha: 0.16)
          : PyxisColors.panel,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: BorderSide(
          color: selected ? PyxisColors.accent : PyxisColors.line,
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
                  _TileThumb(app: app, item: item),
                  if (!item.isFolder && item.entry!.kind == 'video')
                    Positioned(
                      right: 6,
                      bottom: 6,
                      child: Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 6,
                          vertical: 3,
                        ),
                        decoration: BoxDecoration(
                          color: PyxisColors.overlay,
                          borderRadius: BorderRadius.circular(6),
                        ),
                        child: const PyxisIcon('play', size: 12),
                      ),
                    ),
                  Positioned(
                    top: 6,
                    left: 6,
                    child: GestureDetector(
                      onTap: onToggleCheckbox,
                      child: Container(
                        width: 22,
                        height: 22,
                        decoration: BoxDecoration(
                          color: selected
                              ? PyxisColors.accent
                              : PyxisColors.overlay,
                          borderRadius: BorderRadius.circular(6),
                          border: Border.all(
                            color: selected
                                ? PyxisColors.accent
                                : PyxisColors.line,
                          ),
                        ),
                        child: selected
                            ? const Center(
                                child: PyxisIcon(
                                  'check-dark',
                                  size: 13,
                                  color: PyxisColors.onAccent,
                                ),
                              )
                            : null,
                      ),
                    ),
                  ),
                ],
              ),
            ),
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
                    style: const TextStyle(
                      fontSize: 11,
                      color: PyxisColors.muted,
                    ),
                  ),
                ],
              ),
            ),
          ],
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
  });

  final PyxisAppController app;
  final BrowserItem item;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final iconSize = compact ? 20.0 : 34.0;
    if (item.isFolder) {
      return Container(
        color: PyxisColors.panel2,
        alignment: Alignment.center,
        child: PyxisIcon('folder-fill', size: iconSize, color: PyxisColors.accent),
      );
    }

    final entry = item.entry!;
    final media = app.mediaSession;
    final canThumb =
        media != null && (entry.kind == 'image' || entry.kind == 'video');

    if (!canThumb) {
      return Container(
        color: PyxisColors.panel2,
        alignment: Alignment.center,
        child: PyxisIcon(
          entry.kind == 'video'
              ? 'film'
              : entry.kind == 'image'
                  ? 'image'
                  : 'file',
          size: iconSize,
          color: PyxisColors.muted,
        ),
      );
    }

    return Image(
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
        if (entry.kind == 'video') {
          media.videoThumbs.enqueue(entry.id);
        }
        return Container(
          color: PyxisColors.panel2,
          alignment: Alignment.center,
          child: PyxisIcon(
            entry.kind == 'video' ? 'film' : 'image',
            size: iconSize,
            color: PyxisColors.muted,
          ),
        );
      },
    );
  }
}
