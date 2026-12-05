import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/viewer/slideshow_controller.dart';

/// Full-screen encrypted photo lightbox with pinch-to-zoom, pan, double-tap
/// zoom, rotation, keyboard navigation, and integrated slideshow controls.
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
  final TransformationController _transformCtrl = TransformationController();
  final FocusNode _focusNode = FocusNode();

  bool _hudVisible = true;
  bool _showInfo = false;
  int _quarterTurns = 0;

  @override
  void initState() {
    super.initState();
    _slideshow = SlideshowController(
      itemCount: widget.images.length,
      initialIndex: widget.initialIndex,
      onPlayingChanged: (playing) => widget.app.autoLock.setPlaying(playing),
    );
    _slideshow.addListener(_onSlideChanged);
    widget.app.addListener(_onAppStateChanged);
    if (widget.autoStartSlideshow) {
      _slideshow.play();
    }
  }

  void _onAppStateChanged() {
    // Close immediately if the vault locked while the viewer was open!
    if (widget.app.screen != AppScreen.vault && mounted) {
      Navigator.of(context).pop();
    }
  }

  void _onSlideChanged() {
    _resetViewTransform();
    if (mounted) setState(() {});
  }

  void _resetViewTransform() {
    _transformCtrl.value = Matrix4.identity();
    _quarterTurns = 0;
  }

  void _zoomBy(double factor) {
    final currentScale = _transformCtrl.value.getMaxScaleOnAxis();
    final target = (currentScale * factor).clamp(1.0, 6.0);
    _transformCtrl.value = Matrix4.diagonal3Values(target, target, 1.0);
    setState(() {});
  }

  void _toggleDoubleTapZoom() {
    final scale = _transformCtrl.value.getMaxScaleOnAxis();
    if (scale > 1.2) {
      _transformCtrl.value = Matrix4.identity();
    } else {
      _transformCtrl.value = Matrix4.diagonal3Values(2.5, 2.5, 1.0);
    }
    setState(() {});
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
      setState(() {});
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  @override
  void dispose() {
    widget.app.removeListener(_onAppStateChanged);
    _slideshow.removeListener(_onSlideChanged);
    _slideshow.dispose();
    _transformCtrl.dispose();
    _focusNode.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (widget.images.isEmpty) {
      return const Scaffold(body: Center(child: Text('No images to view.')));
    }
    final entry = widget.images[_slideshow.currentIndex];
    final media = widget.app.mediaSession;
    final zoomPct = (_transformCtrl.value.getMaxScaleOnAxis() * 100).round();

    return Focus(
      focusNode: _focusNode,
      autofocus: true,
      onKeyEvent: _onKeyEvent,
      child: Scaffold(
        backgroundColor: Colors.black,
        body: Stack(
          children: [
            // Main interactive pinch/pan/zoom image stage
            GestureDetector(
              onTap: () => setState(() => _hudVisible = !_hudVisible),
              onDoubleTap: _toggleDoubleTapZoom,
              onHorizontalDragEnd: (details) {
                if (_transformCtrl.value.getMaxScaleOnAxis() > 1.05) return;
                final vx = details.primaryVelocity ?? 0;
                if (vx < -200) _slideshow.next();
                if (vx > 200) _slideshow.previous();
              },
              child: Center(
                child: InteractiveViewer(
                  transformationController: _transformCtrl,
                  minScale: 1.0,
                  maxScale: 6.0,
                  child: RotatedBox(
                    quarterTurns: _quarterTurns,
                    child: media != null
                        ? Image(
                            key: ValueKey(entry.id),
                            image: media.fullImageProvider(entry.id),
                            fit: BoxFit.contain,
                            errorBuilder: (_, error, _) => Column(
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
                          )
                        : Container(
                            width: 320,
                            height: 240,
                            color: PyxisColors.panel,
                            alignment: Alignment.center,
                            child: Text(entry.name),
                          ),
                  ),
                ),
              ),
            ),

            // Top HUD bar
            if (_hudVisible)
              Positioned(
                top: 0,
                left: 0,
                right: 0,
                child: Container(
                  color: PyxisColors.overlay,
                  padding: EdgeInsets.only(
                    top: MediaQuery.paddingOf(context).top + 4,
                    left: 8,
                    right: 8,
                    bottom: 6,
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
                              '${_slideshow.currentIndex + 1} / ${widget.images.length} · ${formatSize(entry.size.toInt())} · $zoomPct%',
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

            // Left / Right prev/next buttons
            if (_hudVisible && widget.images.length > 1) ...[
              Positioned(
                left: 10,
                top: 0,
                bottom: 0,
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
              Positioned(
                right: 10,
                top: 0,
                bottom: 0,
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
            ],

            // Bottom slideshow & zoom HUD
            if (_hudVisible)
              Positioned(
                bottom: 0,
                left: 0,
                right: 0,
                child: Container(
                  color: PyxisColors.overlay,
                  padding: EdgeInsets.only(
                    bottom: MediaQuery.paddingOf(context).bottom + 8,
                    top: 8,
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
                        onPressed: () {
                          _resetViewTransform();
                          setState(() {});
                        },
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

            // Optional entry details panel
            if (_showInfo)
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
