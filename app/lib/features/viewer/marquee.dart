import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/theme.dart';

/// Minimum drag distance (logical pixels) before rubberband selection engages.
const double kMarqueeDragThreshold = 6.0;

/// Width (logical pixels) along the trailing edge reserved for desktop
/// scrollbars so dragging the scrollbar never triggers rubberband selection.
const double kScrollbarGutterWidth = 24.0;

/// Returns true when [local] lies inside the trailing-edge scrollbar hit
/// gutter of a viewport of [viewportSize].
bool isInScrollbarGutter(
  Offset local,
  Size viewportSize, {
  bool isRtl = false,
  double gutterWidth = kScrollbarGutterWidth,
}) {
  if (viewportSize.width <= gutterWidth) return false;
  return isRtl
      ? local.dx <= gutterWidth
      : local.dx >= viewportSize.width - gutterWidth;
}

/// Pure rubberband geometry helpers (ported from `ui/marquee.js` + `ui/rubberband.js`).
Rect marqueeRectFromPoints(Offset start, Offset current) {
  final left = math.min(start.dx, current.dx);
  final top = math.min(start.dy, current.dy);
  final right = math.max(start.dx, current.dx);
  final bottom = math.max(start.dy, current.dy);
  return Rect.fromLTRB(left, top, right, bottom);
}

bool marqueePassedThreshold(Offset start, Offset current) {
  return (current - start).distance >= kMarqueeDragThreshold;
}

/// Returns all keys whose bounding rect intersects [selectionRect].
Set<String> intersectingMarqueeKeys(
  Rect selectionRect,
  Map<String, Rect> itemBounds,
) {
  final hits = <String>{};
  for (final entry in itemBounds.entries) {
    if (selectionRect.overlaps(entry.value)) {
      hits.add(entry.key);
    }
  }
  return hits;
}

/// Computes the next selection set from an initial set and marquee hits.
Set<String> combineMarqueeSelection({
  required Set<String> baseSelection,
  required Set<String> hits,
  required bool additive,
}) {
  if (!additive) return Set<String>.from(hits);
  return {...baseSelection, ...hits};
}

/// Translucent rubberband selection box painted over the gallery grid.
class MarqueeOverlay extends StatelessWidget {
  const MarqueeOverlay({super.key, required this.rect});

  final Rect rect;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Positioned.fromRect(
      rect: rect,
      child: IgnorePointer(
        child: Container(
          decoration: BoxDecoration(
            color: p.accent.withValues(alpha: 0.18),
            border: Border.all(color: p.accent, width: 1.5),
            borderRadius: BorderRadius.circular(4),
          ),
        ),
      ),
    );
  }
}
