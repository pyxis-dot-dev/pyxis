import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/viewer/slideshow_controller.dart';

/// Modern encrypted photo lightbox with animated `PageView` swiping,
/// instant cached-thumbnail preview while full resolution decodes,
/// background neighbor prefetching, animated focal-point double-tap zoom,
/// swipe-down-to-dismiss, rotation, keyboard shortcuts, and slideshow controls.
class PhotoViewerScreen extends StatefulWidget {
  const PhotoViewerScreen({
    super.key,
    required this.app,
    required this.images,
    required this.initialIndex,
    this.autoStartSlideshow = false,
    this.onExportEntry,
    this.onDeleteEntry,
  });

  final PyxisAppController app;
  final List<FfiEntryInfo> images;
  final int initialIndex;
  final bool autoStartSlideshow;
  final Future<void> Function(FfiEntryInfo entry)? onExportEntry;
  final Future<bool> Function(FfiEntryInfo entry)? onDeleteEntry;

  @override
  State<PhotoViewerScreen> createState() => _PhotoViewerScreenState();
}

class _PhotoViewerScreenState extends State<PhotoViewerScreen> {
  late final SlideshowController _slideshow;
  late final PageController _pageCtrl;
  final FocusNode _focusNode = FocusNode();

  final Map<int, GlobalKey<_ZoomablePhotoPageState>> _pageKeys = {};
  final Set<String> _prefetchedIds = {};

  bool _hudVisible = true;
  bool _showInfo = false;
  bool _isZoomed = false;
  int _zoomPct = 100;
  int _quarterTurns = 0;
  bool _syncingFromPageView = false;

  // Swipe-down-to-dismiss state (only active at 1.0x zoom).
  double _dismissDragY = 0.0;

  GlobalKey<_ZoomablePhotoPageState> _pageKeyFor(int index) {
    return _pageKeys.putIfAbsent(index, GlobalKey<_ZoomablePhotoPageState>.new);
  }

  _ZoomablePhotoPageState? get _activePage =>
      _pageKeys[_slideshow.currentIndex]?.currentState;

  @override
  void initState() {
    super.initState();
    final safeInitial = widget.images.isEmpty
        ? 0
        : widget.initialIndex.clamp(0, widget.images.length - 1);
    _pageCtrl = PageController(initialPage: safeInitial);
    _slideshow = SlideshowController(
      itemCount: widget.images.length,
      initialIndex: safeInitial,
      onPlayingChanged: (playing) => widget.app.autoLock.setPlaying(playing),
    );
    _slideshow.addListener(_onSlideChanged);
    widget.app.addListener(_onAppStateChanged);
    if (widget.autoStartSlideshow) {
      _slideshow.play();
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _prefetchNeighbors(safeInitial);
    });
  }

  void _onAppStateChanged() {
    // Close immediately if the vault locked while the viewer was open!
    if (widget.app.screen != AppScreen.vault && mounted) {
      Navigator.of(context).pop();
    }
  }

  void _onSlideChanged() {
    final target = _slideshow.currentIndex;
    _quarterTurns = 0;
    _isZoomed = false;
    _zoomPct = 100;
    _dismissDragY = 0.0;

    if (!_syncingFromPageView && _pageCtrl.hasClients) {
      final currentPage = _pageCtrl.page?.round() ?? target;
      if (currentPage != target) {
        if ((currentPage - target).abs() == 1) {
          unawaited(
            _pageCtrl.animateToPage(
              target,
              duration: const Duration(milliseconds: 280),
              curve: Curves.easeOutCubic,
            ),
          );
        } else {
          _pageCtrl.jumpToPage(target);
        }
      }
    }
    _prefetchNeighbors(target);
    if (mounted) setState(() {});
  }

  void _onPageChanged(int page) {
    widget.app.autoLock.recordActivity();
    if (_slideshow.currentIndex == page) {
      _prefetchNeighbors(page);
      return;
    }
    _syncingFromPageView = true;
    try {
      _slideshow.jumpTo(page);
    } finally {
      _syncingFromPageView = false;
    }
  }

  /// Warms neighboring full-resolution images (`+1`, `-1`, `+2`) into
  /// `MediaMemoryCache` and Flutter's decoded `ImageCache` so side-to-side
  /// swipes render instantaneously without waiting for decryption or decode.
  void _prefetchNeighbors(int index) {
    final media = widget.app.mediaSession;
    if (media == null || !mounted || widget.images.isEmpty) return;
    final candidates = <int>[index + 1, index - 1, index + 2];
    for (final i in candidates) {
      if (i < 0 || i >= widget.images.length) continue;
      final id = widget.images[i].id;
      final genKey = '${media.cache.generation}:$id';
      if (_prefetchedIds.contains(genKey)) continue;
      _prefetchedIds.add(genKey);
      unawaited(
        precacheImage(media.fullImageProvider(id), context).catchError((_) {
          _prefetchedIds.remove(genKey);
        }),
      );
    }
  }

  void _onScaleChanged(double scale) {
    final zoomed = scale > 1.02;
    final pct = (scale * 100).round();
    if (zoomed != _isZoomed || pct != _zoomPct) {
      setState(() {
        _isZoomed = zoomed;
        _zoomPct = pct;
      });
    }
  }

  void _zoomBy(double factor) {
    _activePage?.zoomBy(factor);
  }

  void _resetViewTransform() {
    _activePage?.resetTransform();
    setState(() {
      _quarterTurns = 0;
      _isZoomed = false;
      _zoomPct = 100;
    });
  }

  void _onVerticalDragUpdate(DragUpdateDetails details) {
    if (_isZoomed) return;
    final next = _dismissDragY + details.delta.dy;
    setState(() {
      _dismissDragY = next.clamp(0.0, 360.0);
    });
  }

  void _onVerticalDragEnd(DragEndDetails details) {
    if (_isZoomed) return;
    final vy = details.primaryVelocity ?? 0.0;
    if (_dismissDragY > 110.0 || vy > 550.0) {
      Navigator.of(context).pop();
    } else if (_dismissDragY != 0.0) {
      setState(() => _dismissDragY = 0.0);
    }
  }

  KeyEventResult _onKeyEvent(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent) return KeyEventResult.ignored;
    widget.app.autoLock.recordActivity();
    final key = event.logicalKey;
    if (key == LogicalKeyboardKey.escape) {
      Navigator.of(context).pop();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.arrowRight) {
      _slideshow.next();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.arrowLeft) {
      _slideshow.previous();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.space) {
      _slideshow.togglePlay();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.keyR) {
      setState(() => _quarterTurns = (_quarterTurns + 1) % 4);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.keyI) {
      setState(() => _showInfo = !_showInfo);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.equal || key == LogicalKeyboardKey.numpadAdd) {
      _zoomBy(1.25);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.minus ||
        key == LogicalKeyboardKey.numpadSubtract) {
      _zoomBy(0.8);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.digit0) {
      _resetViewTransform();
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  @override
  void dispose() {
    widget.app.removeListener(_onAppStateChanged);
    _slideshow.removeListener(_onSlideChanged);
    _slideshow.dispose();
    _pageCtrl.dispose();
    _focusNode.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (widget.images.isEmpty) {
      return const Scaffold(body: Center(child: Text('No images to view.')));
    }
    final currentIndex = _slideshow.currentIndex;
    final entry = widget.images[currentIndex];
    final dismissFraction = (_dismissDragY / 260.0).clamp(0.0, 1.0);
    final bgOpacity = (1.0 - dismissFraction * 0.78).clamp(0.15, 1.0);
    final dragScale = 1.0 - dismissFraction * 0.14;
    final showHud = _hudVisible && _dismissDragY < 8.0;

    return Focus(
      focusNode: _focusNode,
      autofocus: true,
      onKeyEvent: _onKeyEvent,
      child: Scaffold(
        backgroundColor: Colors.black.withValues(alpha: bgOpacity),
        body: Stack(
          children: [
            // Interactive swipeable PageView with live swipe-down-to-dismiss
            Positioned.fill(
              child: GestureDetector(
                onVerticalDragUpdate: _isZoomed ? null : _onVerticalDragUpdate,
                onVerticalDragEnd: _isZoomed ? null : _onVerticalDragEnd,
                onVerticalDragCancel: () {
                  if (_dismissDragY != 0.0) {
                    setState(() => _dismissDragY = 0.0);
                  }
                },
                child: AnimatedContainer(
                  duration: _dismissDragY == 0.0
                      ? const Duration(milliseconds: 180)
                      : Duration.zero,
                  curve: Curves.easeOutCubic,
                  transform: Matrix4.identity()
                    ..translateByDouble(0.0, _dismissDragY, 0.0, 1.0)
                    ..scaleByDouble(dragScale, dragScale, 1.0, 1.0),
                  transformAlignment: Alignment.center,
                  child: PageView.builder(
                    controller: _pageCtrl,
                    physics: _isZoomed
                        ? const NeverScrollableScrollPhysics()
                        : const BouncingScrollPhysics(),
                    itemCount: widget.images.length,
                    onPageChanged: _onPageChanged,
                    itemBuilder: (context, index) {
                      final pageEntry = widget.images[index];
                      return Padding(
                        padding: const EdgeInsets.symmetric(horizontal: 6),
                        child: _ZoomablePhotoPage(
                          key: _pageKeyFor(index),
                          app: widget.app,
                          entry: pageEntry,
                          quarterTurns: index == currentIndex ? _quarterTurns : 0,
                          onTap: () => setState(() => _hudVisible = !_hudVisible),
                          onScaleChanged: (s) {
                            if (index == _slideshow.currentIndex) {
                              _onScaleChanged(s);
                            }
                          },
                        ),
                      );
                    },
                  ),
                ),
              ),
            ),

            // Top HUD bar
            Positioned(
              top: 0,
              left: 0,
              right: 0,
              child: IgnorePointer(
                ignoring: !showHud,
                child: AnimatedOpacity(
                  opacity: showHud ? 1.0 : 0.0,
                  duration: const Duration(milliseconds: 180),
                  child: Container(
                    decoration: const BoxDecoration(
                      gradient: LinearGradient(
                        begin: Alignment.topCenter,
                        end: Alignment.bottomCenter,
                        colors: [Color(0xDD000000), Color(0x00000000)],
                      ),
                    ),
                    padding: EdgeInsets.only(
                      top: MediaQuery.paddingOf(context).top + 4,
                      left: 8,
                      right: 8,
                      bottom: 14,
                    ),
                    child: Row(
                      children: [
                        IconButton(
                          icon: const PyxisIcon('x', size: 20),
                          tooltip: 'Close (Esc)',
                          onPressed: () => Navigator.of(context).pop(),
                        ),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Text(
                                entry.name,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontWeight: FontWeight.w600,
                                  fontSize: 14,
                                ),
                              ),
                              Text(
                                '${currentIndex + 1} / ${widget.images.length} · ${formatSize(entry.size.toInt())} · $_zoomPct%',
                                style: const TextStyle(
                                  color: PyxisColors.muted,
                                  fontSize: 12,
                                ),
                              ),
                            ],
                          ),
                        ),
                        IconButton(
                          icon: const PyxisIcon('rotate-cw', size: 18),
                          tooltip: 'Rotate (R)',
                          onPressed: () =>
                              setState(() => _quarterTurns = (_quarterTurns + 1) % 4),
                        ),
                        IconButton(
                          icon: const PyxisIcon('info', size: 18),
                          tooltip: 'Details (I)',
                          onPressed: () => setState(() => _showInfo = !_showInfo),
                        ),
                        if (widget.onExportEntry != null)
                          IconButton(
                            icon: const PyxisIcon('folder-up', size: 18),
                            tooltip: 'Export',
                            onPressed: () => unawaited(widget.onExportEntry!(entry)),
                          ),
                      ],
                    ),
                  ),
                ),
              ),
            ),

            // Left / Right prev/next buttons
            if (widget.images.length > 1) ...[
              Positioned(
                left: 10,
                top: 0,
                bottom: 0,
                child: IgnorePointer(
                  ignoring: !showHud,
                  child: AnimatedOpacity(
                    opacity: showHud ? 1.0 : 0.0,
                    duration: const Duration(milliseconds: 180),
                    child: Center(
                      child: IconButton.filledTonal(
                        style: IconButton.styleFrom(
                          backgroundColor: PyxisColors.overlay,
                        ),
                        icon: const PyxisIcon('chevron-left', size: 22),
                        tooltip: 'Previous',
                        onPressed: _slideshow.previous,
                      ),
                    ),
                  ),
                ),
              ),
              Positioned(
                right: 10,
                top: 0,
                bottom: 0,
                child: IgnorePointer(
                  ignoring: !showHud,
                  child: AnimatedOpacity(
                    opacity: showHud ? 1.0 : 0.0,
                    duration: const Duration(milliseconds: 180),
                    child: Center(
                      child: IconButton.filledTonal(
                        style: IconButton.styleFrom(
                          backgroundColor: PyxisColors.overlay,
                        ),
                        icon: const PyxisIcon('chevron-right', size: 22),
                        tooltip: 'Next',
                        onPressed: _slideshow.next,
                      ),
                    ),
                  ),
                ),
              ),
            ],

            // Bottom slideshow & zoom HUD
            Positioned(
              bottom: 0,
              left: 0,
              right: 0,
              child: IgnorePointer(
                ignoring: !showHud,
                child: AnimatedOpacity(
                  opacity: showHud ? 1.0 : 0.0,
                  duration: const Duration(milliseconds: 180),
                  child: Container(
                    decoration: const BoxDecoration(
                      gradient: LinearGradient(
                        begin: Alignment.bottomCenter,
                        end: Alignment.topCenter,
                        colors: [Color(0xDD000000), Color(0x00000000)],
                      ),
                    ),
                    padding: EdgeInsets.only(
                      bottom: MediaQuery.paddingOf(context).bottom + 10,
                      top: 16,
                      left: 12,
                      right: 12,
                    ),
                    child: Wrap(
                      alignment: WrapAlignment.center,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      spacing: 10,
                      children: [
                        if (widget.images.length > 1) ...[
                          FilledButton.icon(
                            onPressed: _slideshow.togglePlay,
                            icon: PyxisIcon(
                              _slideshow.isPlaying ? 'x' : 'play',
                              size: 15,
                              color: PyxisColors.onAccent,
                            ),
                            label: Text(
                              _slideshow.isPlaying ? 'Pause slideshow' : 'Slideshow',
                            ),
                          ),
                          IconButton(
                            icon: PyxisIcon(
                              'shuffle',
                              size: 18,
                              color: _slideshow.shuffle
                                  ? PyxisColors.accent
                                  : PyxisColors.muted,
                            ),
                            tooltip: 'Shuffle',
                            onPressed: _slideshow.toggleShuffle,
                          ),
                          DropdownButton<int>(
                            value: _slideshow.intervalSec,
                            dropdownColor: PyxisColors.panel,
                            underline: const SizedBox.shrink(),
                            items: [
                              for (final s in kSlideshowIntervalsSec)
                                DropdownMenuItem(value: s, child: Text('${s}s')),
                            ],
                            onChanged: (v) {
                              if (v != null) _slideshow.setIntervalSec(v);
                            },
                          ),
                        ],
                        OutlinedButton(
                          onPressed: () => _zoomBy(0.8),
                          child: const Text('−'),
                        ),
                        OutlinedButton(
                          onPressed: _resetViewTransform,
                          child: const Text('Fit'),
                        ),
                        OutlinedButton(
                          onPressed: () => _zoomBy(1.25),
                          child: const Text('+'),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ),

            // Optional entry details panel
            if (_showInfo && showHud)
              Positioned(
                top: MediaQuery.paddingOf(context).top + 60,
                right: 14,
                child: Card(
                  color: PyxisColors.panel,
                  child: Padding(
                    padding: const EdgeInsets.all(14),
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 280),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Text(
                            'File info',
                            style: TextStyle(fontWeight: FontWeight.w600),
                          ),
                          const SizedBox(height: 8),
                          Text('Path: ${entry.name}', style: const TextStyle(fontSize: 12)),
                          Text(
                            'Size: ${formatSize(entry.size.toInt())}',
                            style: const TextStyle(fontSize: 12),
                          ),
                          if (entry.tags.isNotEmpty)
                            Text(
                              'Tags: ${entry.tags.join(', ')}',
                              style: const TextStyle(fontSize: 12),
                            ),
                        ],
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
}

/// Individual photo page inside [PageView] featuring instant cached-thumbnail
/// preview, smooth full-res fade-in, animated focal-point double-tap zoom, and
/// pinch-to-zoom that yields cleanly to horizontal page swipes at 1.0x scale.
class _ZoomablePhotoPage extends StatefulWidget {
  const _ZoomablePhotoPage({
    super.key,
    required this.app,
    required this.entry,
    required this.quarterTurns,
    required this.onTap,
    required this.onScaleChanged,
  });

  final PyxisAppController app;
  final FfiEntryInfo entry;
  final int quarterTurns;
  final VoidCallback onTap;
  final ValueChanged<double> onScaleChanged;

  @override
  State<_ZoomablePhotoPage> createState() => _ZoomablePhotoPageState();
}

class _ZoomablePhotoPageState extends State<_ZoomablePhotoPage>
    with SingleTickerProviderStateMixin {
  final TransformationController _transformCtrl = TransformationController();
  late final AnimationController _zoomAnim;
  Animation<Matrix4>? _matrixTween;
  Offset _doubleTapPosition = Offset.zero;
  bool _isZoomed = false;
  bool _hideThumb = false;

  @override
  void initState() {
    super.initState();
    _zoomAnim = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 220),
    )..addListener(() {
        final anim = _matrixTween;
        if (anim != null) {
          _transformCtrl.value = anim.value;
          _emitScale();
        }
      });
    _transformCtrl.addListener(_emitScale);
  }

  void _emitScale() {
    final scale = _transformCtrl.value.getMaxScaleOnAxis();
    final zoomed = scale > 1.02;
    if (zoomed != _isZoomed && mounted) {
      setState(() => _isZoomed = zoomed);
    }
    widget.onScaleChanged(scale);
  }

  void _animateTo(Matrix4 target) {
    _zoomAnim.stop();
    _matrixTween = Matrix4Tween(
      begin: _transformCtrl.value,
      end: target,
    ).animate(CurvedAnimation(parent: _zoomAnim, curve: Curves.easeOutCubic));
    _zoomAnim.forward(from: 0.0);
  }

  void zoomBy(double factor) {
    final current = _transformCtrl.value.getMaxScaleOnAxis();
    final next = (current * factor).clamp(1.0, 6.0);
    if (next <= 1.01) {
      _animateTo(Matrix4.identity());
    } else {
      final size = context.size ?? const Size(800, 600);
      final cx = size.width / 2;
      final cy = size.height / 2;
      final m = Matrix4.identity()
        ..translateByDouble(cx - cx * next, cy - cy * next, 0.0, 1.0)
        ..scaleByDouble(next, next, 1.0, 1.0);
      _animateTo(m);
    }
  }

  void resetTransform() {
    _zoomAnim.stop();
    _transformCtrl.value = Matrix4.identity();
    _emitScale();
  }

  void _handleDoubleTap() {
    final scale = _transformCtrl.value.getMaxScaleOnAxis();
    if (scale > 1.2) {
      _animateTo(Matrix4.identity());
      return;
    }
    const targetScale = 2.5;
    final size = context.size;
    if (size == null) {
      _animateTo(Matrix4.diagonal3Values(targetScale, targetScale, 1.0));
      return;
    }
    final tap = _doubleTapPosition;
    final tx = (size.width / 2 - tap.dx * targetScale)
        .clamp(size.width * (1 - targetScale), 0.0);
    final ty = (size.height / 2 - tap.dy * targetScale)
        .clamp(size.height * (1 - targetScale), 0.0);
    final m = Matrix4.identity()
      ..translateByDouble(tx, ty, 0.0, 1.0)
      ..scaleByDouble(targetScale, targetScale, 1.0, 1.0);
    _animateTo(m);
  }

  @override
  void dispose() {
    _transformCtrl.removeListener(_emitScale);
    _zoomAnim.dispose();
    _transformCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final media = widget.app.mediaSession;
    final entry = widget.entry;

    if (media == null) {
      return GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: widget.onTap,
        onDoubleTapDown: (d) => _doubleTapPosition = d.localPosition,
        onDoubleTap: _handleDoubleTap,
        child: InteractiveViewer(
          transformationController: _transformCtrl,
          panEnabled: _isZoomed,
          minScale: 1.0,
          maxScale: 6.0,
          child: Center(
            child: RotatedBox(
              quarterTurns: widget.quarterTurns,
              child: Container(
                width: 320,
                height: 240,
                color: PyxisColors.panel,
                alignment: Alignment.center,
                child: Text(entry.name),
              ),
            ),
          ),
        ),
      );
    }

    final thumbProvider = media.thumbnailProvider(
      entry.id,
      cacheBuster: widget.app.thumbVersion(entry.id),
    );
    final fullProvider = media.fullImageProvider(entry.id);

    return GestureDetector(
      behavior: HitTestBehavior.opaque,
      onTap: widget.onTap,
      onDoubleTapDown: (d) => _doubleTapPosition = d.localPosition,
      onDoubleTap: _handleDoubleTap,
      child: InteractiveViewer(
        transformationController: _transformCtrl,
        // Critical for smooth modern gallery swiping: only enable pan when zoomed
        // so horizontal drags at 1.0x go straight to PageView with zero friction!
        panEnabled: _isZoomed,
        minScale: 1.0,
        maxScale: 6.0,
        child: SizedBox.expand(
          child: RotatedBox(
            quarterTurns: widget.quarterTurns,
            child: Stack(
              fit: StackFit.expand,
              children: [
                // Layer 1: Instant cached thumbnail backdrop (visible in <16ms,
                // stays visible until full-res cross-fade finishes so there is zero flash).
                if (!_hideThumb)
                  Image(
                    image: thumbProvider,
                    fit: BoxFit.contain,
                    filterQuality: FilterQuality.medium,
                    gaplessPlayback: true,
                    errorBuilder: (_, _, _) => const SizedBox.shrink(),
                  ),

                // Layer 2: Full-resolution image smoothly cross-fading in
                Image(
                  key: ValueKey('full:${entry.id}'),
                  image: fullProvider,
                  fit: BoxFit.contain,
                  filterQuality: FilterQuality.medium,
                  gaplessPlayback: true,
                  frameBuilder: (context, child, frame, wasSynchronouslyLoaded) {
                    if (wasSynchronouslyLoaded) {
                      if (!_hideThumb) {
                        WidgetsBinding.instance.addPostFrameCallback((_) {
                          if (mounted && !_hideThumb) {
                            setState(() => _hideThumb = true);
                          }
                        });
                      }
                      return child;
                    }
                    final ready = frame != null;
                    return Stack(
                      fit: StackFit.expand,
                      children: [
                        AnimatedOpacity(
                          opacity: ready ? 1.0 : 0.0,
                          duration: const Duration(milliseconds: 140),
                          curve: Curves.easeOut,
                          onEnd: () {
                            if (ready && mounted && !_hideThumb) {
                              setState(() => _hideThumb = true);
                            }
                          },
                          child: child,
                        ),
                        if (!ready)
                          Positioned(
                            right: 16,
                            bottom: math.max(
                              72.0,
                              MediaQuery.paddingOf(context).bottom + 72.0,
                            ),
                            child: const SizedBox(
                              width: 18,
                              height: 18,
                              child: CircularProgressIndicator(
                                strokeWidth: 2,
                                color: PyxisColors.muted,
                              ),
                            ),
                          ),
                      ],
                    );
                  },
                  errorBuilder: (_, error, _) => Center(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const PyxisIcon(
                          'image',
                          size: 48,
                          color: PyxisColors.muted,
                        ),
                        const SizedBox(height: 8),
                        Text(
                          'Could not display ${entry.name}',
                          style: const TextStyle(color: PyxisColors.muted),
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
