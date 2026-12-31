import 'dart:async';
import 'dart:io';
import 'dart:math' as math;

import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/file_date.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/media_theme.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/context_menu.dart';
import 'package:pyxis/features/viewer/slideshow_controller.dart';
import 'package:pyxis/media/media_problem.dart';
import 'package:pyxis/platform/pyxis_os.dart';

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
  final Set<int> _activePointers = {};

  bool _hudVisible = true;
  bool _showInfo = false;
  bool _isZoomed = false;
  int _zoomPct = 100;
  int _quarterTurns = 0;
  bool _syncingFromPageView = false;
  bool _popped = false;
  bool _strippingExif = false;
  bool _detailsSheetOpen = false;
  final Map<String, int> _updatedSizes = {};

  // Swipe-down-to-dismiss state (only active at 1.0x zoom with single pointer).
  double _dismissDragY = 0.0;

  bool get _multiTouch => _activePointers.length >= 2;
  bool get _lockPageScroll => _isZoomed || _multiTouch;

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
    if (widget.app.screen != AppScreen.vault && mounted && !_popped) {
      _popped = true;
      if (Navigator.of(context).canPop()) {
        Navigator.of(context).pop();
      }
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
    if (_slideshow.currentIndex == page) {
      // The slideshow did it, which says nothing about whether somebody is
      // there, or a key or button, which counted already.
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
      final ver = media.fullImageVersion(id);
      final genKey = '${media.cache.generation}:$ver:$id';
      if (_prefetchedIds.contains(genKey)) continue;
      _prefetchedIds.add(genKey);
      unawaited(
        precacheImage(
          media.fullImageProvider(id, cacheVersion: ver),
          context,
        ).catchError((_) {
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
    if (_lockPageScroll) return;
    final next = _dismissDragY + details.delta.dy;
    setState(() {
      _dismissDragY = next.clamp(0.0, 360.0);
    });
  }

  void _onVerticalDragEnd(DragEndDetails details) {
    if (_lockPageScroll) return;
    final vy = details.primaryVelocity ?? 0.0;
    if (_dismissDragY > 110.0 || vy > 550.0) {
      Navigator.of(context).pop();
    } else if (_dismissDragY != 0.0) {
      setState(() => _dismissDragY = 0.0);
    }
  }

  bool _isTouchLayout(BuildContext context) =>
      Platform.isAndroid ||
      Platform.isIOS ||
      PyxisBreakpoints.isMobile(context);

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
      if (_isTouchLayout(context)) {
        if (widget.images.isNotEmpty) {
          unawaited(
            _showMobileDetailsSheet(
              context,
              widget.images[_slideshow.currentIndex],
            ),
          );
        }
      } else {
        setState(() => _showInfo = !_showInfo);
      }
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.equal ||
        key == LogicalKeyboardKey.add ||
        key == LogicalKeyboardKey.numpadAdd ||
        event.character == '+') {
      _zoomBy(1.25);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.minus ||
        key == LogicalKeyboardKey.numpadSubtract ||
        event.character == '-') {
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

  Future<void> _stripMetadata(FfiEntryInfo entry) async {
    if (_strippingExif) return;
    setState(() => _strippingExif = true);
    try {
      final res = await widget.app.backend.stripImageMetadata(
        entryId: entry.id,
      );
      if (!mounted) return;
      if (res.hadMetadata) {
        _updatedSizes[entry.id] = res.newSize;
        final media = widget.app.mediaSession;
        if (media != null) {
          final thumbVer = widget.app.thumbVersion(entry.id);
          final oldThumb = media.thumbnailProvider(
            entry.id,
            cacheBuster: thumbVer,
          );
          final oldFull = media.fullImageProvider(entry.id);
          unawaited(oldThumb.evict());
          unawaited(oldFull.evict());
          media.bumpFullImageVersion(entry.id, thumbCacheBuster: thumbVer);
        }
        _prefetchedIds.removeWhere((k) => k.endsWith(':${entry.id}'));
        widget.app.notifyMediaReplaced(entry.id);
        unawaited(widget.app.refreshVault());
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              content: Text(
                'Removed ${formatSize(res.bytesRemoved)} of EXIF/GPS metadata.',
              ),
            ),
          );
      } else {
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(
            const SnackBar(
              content: Text(
                'No EXIF or GPS metadata found — image is already clean.',
              ),
            ),
          );
      }
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context)
        ..hideCurrentSnackBar()
        ..showSnackBar(
          SnackBar(
            content: Text(PyxisUiError.from(e).message),
            backgroundColor: PyxisPalette.of(context).danger
                .withValues(alpha: 0.9),
          ),
        );
    } finally {
      if (mounted) setState(() => _strippingExif = false);
    }
  }

  Future<void> _showMobileDetailsSheet(
    BuildContext context,
    FfiEntryInfo entry,
  ) async {
    if (_detailsSheetOpen) return;
    _detailsSheetOpen = true;
    final p = PyxisPalette.of(context);
    final readOnly = widget.app.vaultInfo?.readOnly ?? false;
    final canStrip = !readOnly && canStripExifMetadata(entry.name);
    final displaySize = _updatedSizes[entry.id] ?? entry.size.toInt();
    try {
      await showModalBottomSheet<void>(
        context: context,
        builder: (ctx) => SafeArea(
          child: Padding(
            padding: const EdgeInsets.fromLTRB(20, 4, 20, 20),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  entry.name.split('/').last,
                  style: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 10),
                Text(
                  'Path: ${entry.name}',
                  style: TextStyle(fontSize: 13, color: p.muted),
                ),
                const SizedBox(height: 4),
                Text(
                  'Size: ${formatSize(displaySize)} · Zoom: $_zoomPct%',
                  style: TextStyle(fontSize: 13, color: p.muted),
                ),
                if (entry.date case final date?) ...[
                  const SizedBox(height: 4),
                  Text(
                    '${date.source.label}: $date',
                    style: TextStyle(fontSize: 13, color: p.muted),
                  ),
                ],
                if (entry.tags.isNotEmpty) ...[
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      for (final tag in entry.tags)
                        Chip(
                          label: Text(tag, style: const TextStyle(fontSize: 12)),
                          visualDensity: VisualDensity.compact,
                        ),
                    ],
                  ),
                ],
                if (canStrip || _zoomPct != 100) ...[
                  const SizedBox(height: 14),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      if (canStrip)
                        OutlinedButton.icon(
                          icon: const PyxisIcon('shield-check', size: 15),
                          onPressed: _strippingExif
                              ? null
                              : () {
                                  Navigator.of(ctx).pop();
                                  unawaited(_stripMetadata(entry));
                                },
                          label: const Text('Strip EXIF metadata'),
                        ),
                      if (_zoomPct != 100)
                        OutlinedButton(
                          onPressed: () {
                            Navigator.of(ctx).pop();
                            _resetViewTransform();
                          },
                          child: const Text('Reset zoom to 100%'),
                        ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
      );
    } finally {
      _detailsSheetOpen = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    // The black media backdrop stays in every theme on purpose, so this
    // screen always reads the user's DARK palette for its HUD — the dark text
    // a Light theme would give is unreadable on black. PyxisMediaDarkTheme
    // below makes every descendant resolve the same dark tokens.
    final p = PyxisPalette.from(
      brightness: Brightness.dark,
      darkSurface: widget.app.darkSurface,
      accent: widget.app.accentPreset,
      customAccentHex: widget.app.customAccentHex,
    );
    if (widget.images.isEmpty) {
      return const Scaffold(body: Center(child: Text('No images to view.')));
    }
    final currentIndex = _slideshow.currentIndex;
    final entry = widget.images[currentIndex];
    final dismissFraction = (_dismissDragY / 260.0).clamp(0.0, 1.0);
    final bgOpacity = (1.0 - dismissFraction * 0.78).clamp(0.15, 1.0);
    final dragScale = 1.0 - dismissFraction * 0.14;
    final showHud = _hudVisible && _dismissDragY < 8.0;
    final isTouchLayout = _isTouchLayout(context);

    return PyxisMediaDarkTheme(
      app: widget.app,
      child: Focus(
        focusNode: _focusNode,
        autofocus: true,
        onKeyEvent: _onKeyEvent,
        child: Scaffold(
          backgroundColor: Colors.black.withValues(alpha: bgOpacity),
          body: Stack(
            children: [
              // Interactive swipeable PageView with live swipe-down-to-dismiss
              Positioned.fill(
                child: Listener(
                  onPointerDown: (e) {
                    final wasMulti = _multiTouch;
                    _activePointers.add(e.pointer);
                    if (_multiTouch != wasMulti) {
                      setState(() {
                        if (_multiTouch) _dismissDragY = 0.0;
                      });
                    }
                  },
                  onPointerUp: (e) {
                    final wasMulti = _multiTouch;
                    _activePointers.remove(e.pointer);
                    if (_multiTouch != wasMulti && mounted) {
                      setState(() {});
                    }
                  },
                  onPointerCancel: (e) {
                    final wasMulti = _multiTouch;
                    _activePointers.remove(e.pointer);
                    if (_multiTouch != wasMulti && mounted) {
                      setState(() {});
                    }
                  },
                  child: GestureDetector(
                    onVerticalDragUpdate: _lockPageScroll
                        ? null
                        : _onVerticalDragUpdate,
                    onVerticalDragEnd: _lockPageScroll
                        ? null
                        : _onVerticalDragEnd,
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
                        physics: _lockPageScroll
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
                              quarterTurns: index == currentIndex
                                  ? _quarterTurns
                                  : 0,
                              onTap: () =>
                                  setState(() => _hudVisible = !_hudVisible),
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
                                  '${currentIndex + 1} / ${widget.images.length} · ${formatSize(_updatedSizes[entry.id] ?? entry.size.toInt())} · $_zoomPct%',
                                  style: TextStyle(
                                    color: p.muted,
                                    fontSize: 12,
                                  ),
                                ),
                              ],
                            ),
                          ),
                          IconButton(
                            icon: const PyxisIcon('rotate-cw', size: 18),
                            tooltip: 'Rotate (R)',
                            onPressed: () => setState(
                              () => _quarterTurns = (_quarterTurns + 1) % 4,
                            ),
                          ),
                          IconButton(
                            icon: const PyxisIcon('info', size: 18),
                            tooltip: 'Details (I)',
                            onPressed: () {
                              if (isTouchLayout) {
                                unawaited(
                                  _showMobileDetailsSheet(context, entry),
                                );
                              } else {
                                setState(() => _showInfo = !_showInfo);
                              }
                            },
                          ),
                          if (!isPyxisOs && widget.onExportEntry != null)
                            IconButton(
                              icon: const PyxisIcon('folder-up', size: 18),
                              tooltip: 'Export',
                              onPressed: () =>
                                  unawaited(widget.onExportEntry!(entry)),
                            ),
                        ],
                      ),
                    ),
                  ),
                ),
              ),

              // Left / Right prev/next buttons (desktop only — mobile uses swipe)
              if (!isTouchLayout && widget.images.length > 1) ...[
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
                            backgroundColor: p.overlay,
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
                            backgroundColor: p.overlay,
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
              // On touch/mobile devices, omit the redundant zoom buttons (pinch &
              // double-tap zoom work natively) and hide the bar completely for
              // single-image views.
              if (!isTouchLayout || widget.images.length > 1)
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
                          bottom: MediaQuery.paddingOf(context).bottom + 12,
                          top: 16,
                          left: 12,
                          right: 12,
                        ),
                        child: isTouchLayout
                            ? Center(
                                child: Container(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 10,
                                    vertical: 4,
                                  ),
                                  decoration: BoxDecoration(
                                    color: p.panel.withValues(alpha: 0.88),
                                    borderRadius: BorderRadius.circular(28),
                                    border: Border.all(color: p.line),
                                  ),
                                  child: Row(
                                    mainAxisSize: MainAxisSize.min,
                                    children: [
                                      IconButton(
                                        icon: PyxisIcon(
                                          _slideshow.isPlaying
                                              ? 'pause'
                                              : 'play',
                                          size: 18,
                                          color: _slideshow.isPlaying
                                              ? p.accent
                                              : p.text,
                                        ),
                                        tooltip: _slideshow.isPlaying
                                            ? 'Pause slideshow'
                                            : 'Slideshow',
                                        visualDensity: VisualDensity.compact,
                                        onPressed: _slideshow.togglePlay,
                                      ),
                                      IconButton(
                                        icon: PyxisIcon(
                                          'shuffle',
                                          size: 17,
                                          color: _slideshow.shuffle
                                              ? p.accent
                                              : p.muted,
                                        ),
                                        tooltip: 'Shuffle',
                                        visualDensity: VisualDensity.compact,
                                        onPressed: _slideshow.toggleShuffle,
                                      ),
                                      const SizedBox(width: 4),
                                      DropdownButton<int>(
                                        value: _slideshow.intervalSec,
                                        isDense: true,
                                        dropdownColor: p.panel,
                                        underline: const SizedBox.shrink(),
                                        style: TextStyle(
                                          fontSize: 13,
                                          color: p.text,
                                        ),
                                        items: [
                                          for (final s
                                              in kSlideshowIntervalsSec)
                                            DropdownMenuItem(
                                              value: s,
                                              child: Text('${s}s'),
                                            ),
                                        ],
                                        onChanged: (v) {
                                          if (v != null) {
                                            _slideshow.setIntervalSec(v);
                                          }
                                        },
                                      ),
                                    ],
                                  ),
                                ),
                              )
                            : Wrap(
                                alignment: WrapAlignment.center,
                                crossAxisAlignment: WrapCrossAlignment.center,
                                spacing: 10,
                                children: [
                                  if (widget.images.length > 1) ...[
                                    FilledButton.icon(
                                      onPressed: _slideshow.togglePlay,
                                      icon: PyxisIcon(
                                        _slideshow.isPlaying ? 'pause' : 'play',
                                        size: 15,
                                        color: p.onAccent,
                                      ),
                                      label: Text(
                                        _slideshow.isPlaying
                                            ? 'Pause slideshow'
                                            : 'Slideshow',
                                      ),
                                    ),
                                    IconButton(
                                      icon: PyxisIcon(
                                        'shuffle',
                                        size: 18,
                                        color: _slideshow.shuffle
                                            ? p.accent
                                            : p.muted,
                                      ),
                                      tooltip: 'Shuffle',
                                      onPressed: _slideshow.toggleShuffle,
                                    ),
                                    DropdownButton<int>(
                                      value: _slideshow.intervalSec,
                                      dropdownColor: p.panel,
                                      underline: const SizedBox.shrink(),
                                      items: [
                                        for (final s in kSlideshowIntervalsSec)
                                          DropdownMenuItem(
                                            value: s,
                                            child: Text('${s}s'),
                                          ),
                                      ],
                                      onChanged: (v) {
                                        if (v != null) {
                                          _slideshow.setIntervalSec(v);
                                        }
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

              // Optional entry details panel (desktop; mobile uses a bottom sheet)
              if (!isTouchLayout && _showInfo && showHud)
                Positioned(
                  top: MediaQuery.paddingOf(context).top + 60,
                  right: 14,
                  child: Card(
                    color: p.panel,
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
                            Text(
                              'Path: ${entry.name}',
                              style: const TextStyle(fontSize: 12),
                            ),
                            Text(
                              'Size: ${formatSize(_updatedSizes[entry.id] ?? entry.size.toInt())}',
                              style: const TextStyle(fontSize: 12),
                            ),
                            if (entry.date case final date?)
                              Text(
                                '${date.source.label}: $date',
                                style: const TextStyle(fontSize: 12),
                              ),
                            if (entry.tags.isNotEmpty)
                              Text(
                                'Tags: ${entry.tags.join(', ')}',
                                style: const TextStyle(fontSize: 12),
                              ),
                            if (!(widget.app.vaultInfo?.readOnly ?? false) &&
                                canStripExifMetadata(entry.name)) ...[
                              const SizedBox(height: 10),
                              OutlinedButton.icon(
                                icon: const PyxisIcon('shield-check', size: 14),
                                onPressed: _strippingExif
                                    ? null
                                    : () => unawaited(_stripMetadata(entry)),
                                label: Text(
                                  _strippingExif
                                      ? 'Stripping metadata…'
                                      : 'Strip EXIF metadata',
                                ),
                              ),
                            ],
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }
}

/// Why the photo [name] does not show.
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

  // Raw 2-finger pinch tracking (runs in Listener before the gesture arena so
  // PageView / swipe-down can never steal a pinch gesture).
  final Map<int, Offset> _pointers = {};
  double? _lastPinchDist;
  Offset? _lastPinchFocal;

  @override
  void initState() {
    super.initState();
    _zoomAnim =
        AnimationController(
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

  Matrix4 _clampedTransform(double scale, double tx, double ty) {
    final clampedScale = scale.clamp(1.0, 6.0);
    if (clampedScale <= 1.001) return Matrix4.identity();
    final size = context.size;
    if (size == null) {
      return Matrix4.identity()
        ..translateByDouble(tx, ty, 0.0, 1.0)
        ..scaleByDouble(clampedScale, clampedScale, 1.0, 1.0);
    }
    final minX = size.width * (1.0 - clampedScale);
    final minY = size.height * (1.0 - clampedScale);
    final clampedX = tx.clamp(minX, 0.0);
    final clampedY = ty.clamp(minY, 0.0);
    return Matrix4.identity()
      ..translateByDouble(clampedX, clampedY, 0.0, 1.0)
      ..scaleByDouble(clampedScale, clampedScale, 1.0, 1.0);
  }

  void _applyFocalScale(
    double factor,
    Offset focal, {
    Offset panDelta = Offset.zero,
  }) {
    _zoomAnim.stop();
    final m = _transformCtrl.value;
    final curScale = m.getMaxScaleOnAxis();
    final nextScale = (curScale * factor).clamp(1.0, 6.0);
    if (nextScale <= 1.001) {
      _transformCtrl.value = Matrix4.identity();
      return;
    }
    final curTx = m.storage[12];
    final curTy = m.storage[13];
    final ratio = nextScale / curScale;
    final nextTx = focal.dx - (focal.dx - curTx) * ratio + panDelta.dx;
    final nextTy = focal.dy - (focal.dy - curTy) * ratio + panDelta.dy;
    _transformCtrl.value = _clampedTransform(nextScale, nextTx, nextTy);
  }

  void _onPointerDown(PointerDownEvent e) {
    _pointers[e.pointer] = e.localPosition;
    if (_pointers.length == 2) {
      final pts = _pointers.values.toList();
      _lastPinchDist = (pts[0] - pts[1]).distance;
      _lastPinchFocal = (pts[0] + pts[1]) / 2;
      _zoomAnim.stop();
    }
  }

  void _onPointerMove(PointerMoveEvent e) {
    if (!_pointers.containsKey(e.pointer)) return;
    _pointers[e.pointer] = e.localPosition;
    if (_pointers.length == 2) {
      final pts = _pointers.values.toList();
      final dist = (pts[0] - pts[1]).distance;
      final focal = (pts[0] + pts[1]) / 2;
      final prevDist = _lastPinchDist;
      final prevFocal = _lastPinchFocal;
      if (prevDist != null && prevDist > 4.0 && prevFocal != null) {
        final factor = (dist / prevDist).clamp(0.5, 2.0);
        _applyFocalScale(factor, focal, panDelta: focal - prevFocal);
      }
      _lastPinchDist = dist;
      _lastPinchFocal = focal;
    }
  }

  void _onPointerEnd(PointerEvent e) {
    final wasPinching = _pointers.length >= 2;
    _pointers.remove(e.pointer);
    if (_pointers.length < 2) {
      _lastPinchDist = null;
      _lastPinchFocal = null;
      if (wasPinching && _transformCtrl.value.getMaxScaleOnAxis() < 1.05) {
        _animateTo(Matrix4.identity());
      }
    }
  }

  void _onPointerSignal(PointerSignalEvent e) {
    if (e is PointerScaleEvent) {
      _applyFocalScale(e.scale, e.localPosition);
    } else if (e is PointerScrollEvent) {
      final keys = HardwareKeyboard.instance.logicalKeysPressed;
      final ctrl =
          keys.contains(LogicalKeyboardKey.controlLeft) ||
          keys.contains(LogicalKeyboardKey.controlRight) ||
          keys.contains(LogicalKeyboardKey.metaLeft) ||
          keys.contains(LogicalKeyboardKey.metaRight);
      if (ctrl && e.scrollDelta.dy != 0) {
        final factor = e.scrollDelta.dy < 0 ? 1.15 : (1.0 / 1.15);
        _applyFocalScale(factor, e.localPosition);
      }
    }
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
      _animateTo(_clampedTransform(next, cx - cx * next, cy - cy * next));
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
    _animateTo(
      _clampedTransform(
        targetScale,
        size.width / 2 - tap.dx * targetScale,
        size.height / 2 - tap.dy * targetScale,
      ),
    );
  }

  @override
  void dispose() {
    _transformCtrl.removeListener(_emitScale);
    _zoomAnim.dispose();
    _transformCtrl.dispose();
    super.dispose();
  }

  Widget _wrapZoomable(Widget child) {
    return Listener(
      behavior: HitTestBehavior.opaque,
      onPointerDown: _onPointerDown,
      onPointerMove: _onPointerMove,
      onPointerUp: _onPointerEnd,
      onPointerCancel: _onPointerEnd,
      onPointerSignal: _onPointerSignal,
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: widget.onTap,
        onDoubleTapDown: (d) => _doubleTapPosition = d.localPosition,
        onDoubleTap: _handleDoubleTap,
        child: InteractiveViewer(
          transformationController: _transformCtrl,
          // Two-finger pinch is handled directly in Listener above; InteractiveViewer
          // handles smooth single-finger panning only when zoomed in so 1.0x horizontal
          // swipes go straight to PageView with zero gesture-arena friction.
          panEnabled: _isZoomed && _pointers.length < 2,
          scaleEnabled: false,
          minScale: 1.0,
          maxScale: 6.0,
          child: child,
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final media = widget.app.mediaSession;
    final entry = widget.entry;

    if (media == null) {
      return _wrapZoomable(
        Center(
          child: RotatedBox(
            quarterTurns: widget.quarterTurns,
            child: Container(
              width: 320,
              height: 240,
              color: p.panel,
              alignment: Alignment.center,
              child: Text(entry.name),
            ),
          ),
        ),
      );
    }

    final thumbProvider = media.thumbnailProvider(
      entry.id,
      cacheBuster: widget.app.thumbVersion(entry.id),
    );
    final fullVersion = media.fullImageVersion(entry.id);
    final fullProvider = media.fullImageProvider(
      entry.id,
      cacheVersion: fullVersion,
    );

    return _wrapZoomable(
      Hero(
        tag: 'pyxis-entry-${entry.id}',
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
                  key: ValueKey('full:${entry.id}:$fullVersion'),
                  image: fullProvider,
                  fit: BoxFit.contain,
                  filterQuality: FilterQuality.medium,
                  gaplessPlayback: true,
                  frameBuilder:
                      (context, child, frame, wasSynchronouslyLoaded) {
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
                                child: SizedBox(
                                  width: 18,
                                  height: 18,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                    color: p.muted,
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
                        PyxisIcon('image', size: 48, color: p.muted),
                        const SizedBox(height: 8),
                        Text(
                          describePictureProblem(error, entry.name),
                          textAlign: TextAlign.center,
                          style: TextStyle(color: p.muted),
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
