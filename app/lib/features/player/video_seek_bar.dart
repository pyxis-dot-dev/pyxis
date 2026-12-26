import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';

/// Video scrubber: a thin bar that thickens under the pointer, shows what is
/// buffered and any A-B loop, and previews the time under a hovering mouse.
///
/// Only the bar repaints on position ticks ([position] and [buffer] are
/// listenables), so playback never rebuilds the rest of the player HUD.
///
/// While dragging, [onScrub] fires at most every [scrubInterval] (callers do
/// fast keyframe seeks there) and [onSeek] fires once on release, with the
/// exact target.
class VideoSeekBar extends StatefulWidget {
  const VideoSeekBar({
    super.key,
    required this.position,
    required this.buffer,
    required this.duration,
    required this.onSeek,
    this.onScrub,
    this.onInteraction,
    this.loopA,
    this.loopB,
    this.enabled = true,
  });

  final ValueListenable<Duration> position;
  final ValueListenable<Duration> buffer;
  final Duration duration;
  final ValueChanged<Duration> onSeek;
  final ValueChanged<Duration>? onScrub;
  final VoidCallback? onInteraction;
  final Duration? loopA;
  final Duration? loopB;
  final bool enabled;

  static const Duration scrubInterval = Duration(milliseconds: 90);

  @override
  State<VideoSeekBar> createState() => _VideoSeekBarState();
}

class _VideoSeekBarState extends State<VideoSeekBar> {
  double? _hoverX;
  double? _dragFraction;
  DateTime _lastScrub = DateTime.fromMillisecondsSinceEpoch(0);
  Timer? _trailingScrub;
  Timer? _commitTimer;

  bool get _active => widget.enabled && widget.duration > Duration.zero;

  Duration _at(double fraction) => Duration(
    milliseconds: (widget.duration.inMilliseconds * fraction.clamp(0.0, 1.0))
        .round(),
  );

  double _fractionFor(double dx, double width) =>
      width <= 0 ? 0 : (dx / width).clamp(0.0, 1.0);

  void _scrubTo(double fraction) {
    _commitTimer?.cancel();
    widget.onInteraction?.call();
    setState(() => _dragFraction = fraction);
    final scrub = widget.onScrub;
    if (scrub == null) return;
    final now = DateTime.now();
    _trailingScrub?.cancel();
    if (now.difference(_lastScrub) >= VideoSeekBar.scrubInterval) {
      _lastScrub = now;
      scrub(_at(fraction));
    } else {
      // Land the last position of a fast drag even if no further move comes.
      _trailingScrub = Timer(VideoSeekBar.scrubInterval, () {
        final f = _dragFraction;
        if (mounted && f != null) {
          _lastScrub = DateTime.now();
          scrub(_at(f));
        }
      });
    }
  }

  void _commit() {
    _trailingScrub?.cancel();
    _commitTimer?.cancel();
    final f = _dragFraction;
    if (f != null) widget.onSeek(_at(f));
    // Hold the dragged position for a moment so the thumb does not flick back
    // to the old time before the seek's first position report arrives.
    _commitTimer = Timer(const Duration(milliseconds: 250), () {
      if (mounted) setState(() => _dragFraction = null);
    });
  }

  @override
  void dispose() {
    _trailingScrub?.cancel();
    _commitTimer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return LayoutBuilder(
      builder: (context, constraints) {
        final width = constraints.maxWidth;
        final hovering = _hoverX != null || _dragFraction != null;
        final previewFraction =
            _dragFraction ??
            (_hoverX == null ? null : _fractionFor(_hoverX!, width));
        return MouseRegion(
          cursor: _active ? SystemMouseCursors.click : MouseCursor.defer,
          onHover: _active
              ? (e) => setState(() => _hoverX = e.localPosition.dx)
              : null,
          onExit: (_) => setState(() => _hoverX = null),
          child: GestureDetector(
            behavior: HitTestBehavior.opaque,
            onTapDown: _active
                ? (d) => _scrubTo(_fractionFor(d.localPosition.dx, width))
                : null,
            onTapUp: _active ? (_) => _commit() : null,
            // A drag that starts as a tap cancels the tap first; the drag
            // then sets its own position.
            onTapCancel: () {
              _trailingScrub?.cancel();
              _commitTimer?.cancel();
              setState(() => _dragFraction = null);
            },
            onHorizontalDragStart: _active
                ? (d) => _scrubTo(_fractionFor(d.localPosition.dx, width))
                : null,
            onHorizontalDragUpdate: _active
                ? (d) => _scrubTo(_fractionFor(d.localPosition.dx, width))
                : null,
            onHorizontalDragEnd: _active ? (_) => _commit() : null,
            onHorizontalDragCancel: _active ? _commit : null,
            child: SizedBox(
              height: 28,
              child: Stack(
                clipBehavior: Clip.none,
                children: [
                  Positioned.fill(
                    child: RepaintBoundary(
                      child: CustomPaint(
                        painter: _SeekBarPainter(
                          position: widget.position,
                          buffer: widget.buffer,
                          duration: widget.duration,
                          dragFraction: _dragFraction,
                          loopA: widget.loopA,
                          loopB: widget.loopB,
                          thick: hovering,
                          showThumb: hovering || _isTouchPlatform,
                          accent: p.accent,
                        ),
                      ),
                    ),
                  ),
                  if (previewFraction != null && _active)
                    Positioned(
                      left: (previewFraction * width - 28).clamp(
                        0.0,
                        (width - 56).clamp(0.0, double.infinity),
                      ),
                      bottom: 26,
                      child: IgnorePointer(
                        child: Container(
                          width: 56,
                          padding: const EdgeInsets.symmetric(vertical: 3),
                          alignment: Alignment.center,
                          decoration: BoxDecoration(
                            color: const Color(0xE6000000),
                            borderRadius: BorderRadius.circular(6),
                          ),
                          child: Text(
                            formatDuration(_at(previewFraction)),
                            style: const TextStyle(
                              fontSize: 11,
                              fontFeatures: [FontFeature.tabularFigures()],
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
      },
    );
  }

  bool get _isTouchPlatform =>
      defaultTargetPlatform == TargetPlatform.android ||
      defaultTargetPlatform == TargetPlatform.iOS;
}

class _SeekBarPainter extends CustomPainter {
  _SeekBarPainter({
    required this.position,
    required this.buffer,
    required this.duration,
    required this.dragFraction,
    required this.loopA,
    required this.loopB,
    required this.thick,
    required this.showThumb,
    required this.accent,
  }) : super(repaint: Listenable.merge([position, buffer]));

  final ValueListenable<Duration> position;
  final ValueListenable<Duration> buffer;
  final Duration duration;
  final double? dragFraction;
  final Duration? loopA;
  final Duration? loopB;
  final bool thick;
  final bool showThumb;
  final Color accent;

  double _frac(Duration d) {
    final total = duration.inMicroseconds;
    if (total <= 0) return 0;
    return (d.inMicroseconds / total).clamp(0.0, 1.0);
  }

  @override
  void paint(Canvas canvas, Size size) {
    final h = thick ? 5.0 : 3.0;
    final cy = size.height / 2;
    final track = RRect.fromLTRBR(
      0,
      cy - h / 2,
      size.width,
      cy + h / 2,
      Radius.circular(h / 2),
    );
    canvas.save();
    canvas.clipRRect(track);
    canvas.drawRect(track.outerRect, Paint()..color = const Color(0x40FFFFFF));
    final bufferX = _frac(buffer.value) * size.width;
    canvas.drawRect(
      Rect.fromLTRB(0, track.top, bufferX, track.bottom),
      Paint()..color = const Color(0x59FFFFFF),
    );
    final a = loopA;
    if (a != null) {
      final ax = _frac(a) * size.width;
      final b = loopB;
      final bx = b == null ? ax + 2 : _frac(b) * size.width;
      canvas.drawRect(
        Rect.fromLTRB(ax, track.top, bx, track.bottom),
        Paint()..color = accent.withValues(alpha: 0.45),
      );
    }
    final progress = dragFraction ?? _frac(position.value);
    final px = progress * size.width;
    canvas.drawRect(
      Rect.fromLTRB(0, track.top, px, track.bottom),
      Paint()..color = accent,
    );
    canvas.restore();

    for (final mark in [loopA, loopB]) {
      if (mark == null) continue;
      final x = _frac(mark) * size.width;
      canvas.drawRect(
        Rect.fromLTRB(x - 1, cy - 7, x + 1, cy + 7),
        Paint()..color = accent,
      );
    }

    if (showThumb) {
      canvas.drawCircle(Offset(px, cy), thick ? 7 : 6, Paint()..color = accent);
    }
  }

  @override
  bool shouldRepaint(_SeekBarPainter old) =>
      old.duration != duration ||
      old.dragFraction != dragFraction ||
      old.loopA != loopA ||
      old.loopB != loopB ||
      old.thick != thick ||
      old.showThumb != showThumb ||
      old.accent != accent ||
      old.position != position ||
      old.buffer != buffer;
}
