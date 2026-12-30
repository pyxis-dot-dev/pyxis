import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/media_theme.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/viewer/slideshow_controller.dart';
import 'package:pyxis/media/media_problem.dart';
import 'package:pyxis/tv/tv_theme.dart';

/// Full-screen 10-foot Android TV photo viewer and slideshow reusing
/// [PyxisImageProvider] (via `app.mediaSession`) and [SlideshowController].
class TvPhotoViewerScreen extends StatefulWidget {
  const TvPhotoViewerScreen({
    super.key,
    required this.app,
    required this.images,
    required this.initialIndex,
    this.autoStartSlideshow = false,
  });

  final PyxisAppController app;
  final List<FfiEntryInfo> images;
  final int initialIndex;
  final bool autoStartSlideshow;

  @override
  State<TvPhotoViewerScreen> createState() => _TvPhotoViewerScreenState();
}

class _TvPhotoViewerScreenState extends State<TvPhotoViewerScreen> {
  late final SlideshowController _slideshow;
  final FocusNode _focusNode = FocusNode();
  bool _showOverlay = false;
  bool _popped = false;

  String _baseName(String path) {
    final idx = path.lastIndexOf('/');
    return idx >= 0 ? path.substring(idx + 1) : path;
  }

  @override
  void initState() {
    super.initState();
    final safeIdx = widget.images.isEmpty
        ? 0
        : widget.initialIndex.clamp(0, widget.images.length - 1);
    _slideshow = SlideshowController(
      itemCount: widget.images.length,
      initialIndex: safeIdx,
      onPlayingChanged: (playing) =>
          widget.app.autoLock.setPlayingSource('slideshow', playing),
    );
    _slideshow.addListener(_onSlideChanged);
    widget.app.addListener(_onAppStateChanged);
    if (widget.autoStartSlideshow) {
      _slideshow.play();
    }
  }

  @override
  void dispose() {
    widget.app.removeListener(_onAppStateChanged);
    _slideshow.removeListener(_onSlideChanged);
    _slideshow.dispose();
    widget.app.autoLock.setPlayingSource('slideshow', false);
    _focusNode.dispose();
    super.dispose();
  }

  /// The slideshow does this too, so it says nothing about whether somebody is
  /// there. What the viewer presses counts anyway.
  void _onSlideChanged() {
    if (mounted) setState(() {});
  }

  void _onAppStateChanged() {
    if (widget.app.screen != AppScreen.vault && mounted && !_popped) {
      _popped = true;
      if (Navigator.of(context).canPop()) {
        Navigator.of(context).pop();
      }
    }
  }

  void _exit() {
    if (_popped) return;
    _popped = true;
    Navigator.of(context).pop();
  }

  KeyEventResult _handleKeyEvent(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent) return KeyEventResult.ignored;
    final key = event.logicalKey;

    if (isTvBackKey(key)) {
      _exit();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.arrowRight ||
        key == LogicalKeyboardKey.mediaTrackNext) {
      _slideshow.next();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.arrowLeft ||
        key == LogicalKeyboardKey.mediaTrackPrevious) {
      _slideshow.previous();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.mediaPlayPause || isTvActivateKey(key)) {
      _slideshow.togglePlay();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.arrowUp) {
      setState(() => _showOverlay = !_showOverlay);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.arrowDown && _showOverlay) {
      setState(() => _showOverlay = false);
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  @override
  Widget build(BuildContext context) {
    return PyxisMediaDarkTheme(
      app: widget.app,
      child: Builder(
        builder: (context) {
          final p = PyxisPalette.of(context);
          final hasImages = widget.images.isNotEmpty;
          final entry = hasImages ? widget.images[_slideshow.currentIndex] : null;
          final media = widget.app.mediaSession;

          return PopScope(
            canPop: false,
            onPopInvokedWithResult: (didPop, _) {
              if (!didPop) _exit();
            },
            child: Focus(
              focusNode: _focusNode,
              autofocus: true,
              onKeyEvent: _handleKeyEvent,
              child: Scaffold(
              backgroundColor: p.bg,
              body: Stack(
                fit: StackFit.expand,
                children: [
                  if (entry == null)
                    Center(
                      child: Text(
                        'No photos in this folder.',
                        style: TextStyle(color: p.muted, fontSize: 18),
                      ),
                    )
                  else if (media != null)
                    Center(
                      child: Image(
                        key: ValueKey<String>(entry.id),
                        image: media.fullImageProvider(entry.id),
                        fit: BoxFit.contain,
                        frameBuilder: (context, child, frame, _) {
                          if (frame != null) return child;
                          return _PhotoPlaceholder(entry: entry, name: _baseName(entry.name));
                        },
                        errorBuilder: (_, error, _) => _PhotoPlaceholder(
                          entry: entry,
                          name: describePictureProblem(
                            error,
                            _baseName(entry.name),
                          ),
                        ),
                      ),
                    )
                  else
                    _PhotoPlaceholder(
                      entry: entry,
                      name: _baseName(entry.name),
                    ),
                  if (entry != null)
                    Positioned(
                      left: 48,
                      right: 48,
                      bottom: 27,
                      child: Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 20,
                          vertical: 12,
                        ),
                        decoration: BoxDecoration(
                          color: p.overlay,
                          borderRadius: BorderRadius.circular(12),
                          border: Border.all(color: p.line),
                        ),
                        child: Row(
                          children: [
                            Expanded(
                              child: Text(
                                _baseName(entry.name),
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  color: p.text,
                                  fontSize: 18,
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                            ),
                            const SizedBox(width: 12),
                            Text(
                              '${_slideshow.currentIndex + 1} / ${widget.images.length}',
                              style: TextStyle(color: p.muted, fontSize: 15),
                            ),
                            const SizedBox(width: 14),
                            TvBadge(
                              label: _slideshow.isPlaying
                                  ? 'Slideshow ON (${_slideshow.intervalSec}s)'
                                  : 'Slideshow OFF',
                              color: _slideshow.isPlaying
                                  ? p.accent.withValues(alpha: 0.2)
                                  : p.panel2,
                              textColor: _slideshow.isPlaying
                                  ? p.accent
                                  : p.muted,
                            ),
                          ],
                        ),
                      ),
                    ),
                  if (_showOverlay && entry != null)
                    Positioned(
                      key: const Key('tv_photo_info_overlay'),
                      top: 27,
                      left: 48,
                      right: 48,
                      child: Container(
                        padding: const EdgeInsets.all(20),
                        decoration: BoxDecoration(
                          color: p.overlay,
                          borderRadius: BorderRadius.circular(14),
                          border: Border.all(color: p.accent, width: 1.5),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Row(
                              children: [
                                Expanded(
                                  child: Text(
                                    entry.name,
                                    style: TextStyle(
                                      color: p.text,
                                      fontSize: 18,
                                      fontWeight: FontWeight.w700,
                                    ),
                                  ),
                                ),
                                Text(
                                  formatSize(entry.size.toInt()),
                                  style: TextStyle(
                                    color: p.muted,
                                    fontSize: 15,
                                  ),
                                ),
                              ],
                            ),
                            const SizedBox(height: 14),
                            Wrap(
                              spacing: 10,
                              runSpacing: 10,
                              children: [
                                for (final sec in kSlideshowIntervalsSec)
                                  TvActionButton(
                                    label: '${sec}s',
                                    compact: true,
                                    selected: _slideshow.intervalSec == sec,
                                    onPressed: () =>
                                        _slideshow.setIntervalSec(sec),
                                  ),
                                TvActionButton(
                                  label: _slideshow.shuffle
                                      ? 'Shuffle: ON'
                                      : 'Shuffle: OFF',
                                  compact: true,
                                  selected: _slideshow.shuffle,
                                  onPressed: _slideshow.toggleShuffle,
                                ),
                                TvActionButton(
                                  label: _slideshow.loop
                                      ? 'Loop: ON'
                                      : 'Loop: OFF',
                                  compact: true,
                                  selected: _slideshow.loop,
                                  onPressed: _slideshow.toggleLoop,
                                ),
                              ],
                            ),
                          ],
                        ),
                      ),
                    ),
                ],
              ),
            ),
          ),
          );
        },
      ),
    );
  }
}

class _PhotoPlaceholder extends StatelessWidget {
  const _PhotoPlaceholder({required this.entry, required this.name});

  final FfiEntryInfo entry;
  final String name;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          PyxisIcon('image', size: 68, color: p.accent),
          const SizedBox(height: 16),
          Text(
            name,
            textAlign: TextAlign.center,
            style: TextStyle(
              color: p.text,
              fontSize: 22,
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 6),
          Text(
            formatSize(entry.size.toInt()),
            style: TextStyle(color: p.muted, fontSize: 15),
          ),
        ],
      ),
    );
  }
}
