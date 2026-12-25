import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/theme.dart';

/// Fades and slides a HUD layer in and out together, ignoring pointers while
/// hidden.
class VideoHudFade extends StatelessWidget {
  const VideoHudFade({
    super.key,
    required this.visible,
    required this.child,
    this.offset = Offset.zero,
    this.reducedMotion = false,
  });

  final bool visible;
  final Offset offset;
  final bool reducedMotion;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final duration = Duration(milliseconds: reducedMotion ? 0 : 200);
    return IgnorePointer(
      ignoring: !visible,
      child: AnimatedOpacity(
        opacity: visible ? 1 : 0,
        duration: duration,
        curve: Curves.easeOut,
        child: AnimatedSlide(
          offset: visible ? Offset.zero : offset,
          duration: duration,
          curve: Curves.easeOutCubic,
          child: child,
        ),
      ),
    );
  }
}

/// Large round translucent button for the centre of the picture.
class VideoRoundButton extends StatelessWidget {
  const VideoRoundButton({
    super.key,
    required this.icon,
    required this.tooltip,
    required this.onPressed,
    this.size = 56,
    this.iconSize = 26,
  });

  final String icon;
  final String tooltip;
  final VoidCallback? onPressed;
  final double size;
  final double iconSize;

  @override
  Widget build(BuildContext context) {
    return Tooltip(
      message: tooltip,
      child: Material(
        color: const Color(0x8C000000),
        shape: const CircleBorder(side: BorderSide(color: Color(0x33FFFFFF))),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onPressed,
          child: SizedBox(
            width: size,
            height: size,
            child: Center(
              child: PyxisIcon(icon, size: iconSize, color: Colors.white),
            ),
          ),
        ),
      ),
    );
  }
}

/// Brief centre-screen pop of a play/pause icon after a click or key press.
class VideoFlashIcon extends StatelessWidget {
  const VideoFlashIcon({super.key, required this.icon});

  final String icon;

  @override
  Widget build(BuildContext context) {
    return IgnorePointer(
      child: TweenAnimationBuilder<double>(
        tween: Tween(begin: 0, end: 1),
        duration: const Duration(milliseconds: 520),
        curve: Curves.easeOut,
        builder: (context, t, child) => Opacity(
          opacity: (1 - t).clamp(0.0, 1.0),
          child: Transform.scale(scale: 0.85 + 0.45 * t, child: child),
        ),
        child: Container(
          width: 72,
          height: 72,
          decoration: const BoxDecoration(
            color: Color(0x99000000),
            shape: BoxShape.circle,
          ),
          child: Center(child: PyxisIcon(icon, size: 30, color: Colors.white)),
        ),
      ),
    );
  }
}

/// Double-tap seek feedback: a soft half-disc on the tapped side with the
/// total skipped so far ("+30 s").
class VideoSeekRipple extends StatelessWidget {
  const VideoSeekRipple({
    super.key,
    required this.forward,
    required this.seconds,
  });

  final bool forward;
  final int seconds;

  @override
  Widget build(BuildContext context) {
    return IgnorePointer(
      child: LayoutBuilder(
        builder: (context, c) {
          final w = c.maxWidth * 0.36;
          return Align(
            alignment: forward ? Alignment.centerRight : Alignment.centerLeft,
            child: Container(
              width: w,
              height: c.maxHeight,
              decoration: BoxDecoration(
                color: const Color(0x26FFFFFF),
                borderRadius: forward
                    ? BorderRadius.horizontal(left: Radius.circular(w))
                    : BorderRadius.horizontal(right: Radius.circular(w)),
              ),
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  PyxisIcon(
                    forward ? 'rotate-cw' : 'rotate-ccw',
                    size: 28,
                    color: Colors.white,
                  ),
                  const SizedBox(height: 6),
                  Text(
                    '${forward ? '+' : '−'}$seconds s',
                    style: const TextStyle(
                      color: Colors.white,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ],
              ),
            ),
          );
        },
      ),
    );
  }
}

/// Small rounded label at the top centre for volume, speed, zoom and mode
/// changes.
class VideoOsdPill extends StatelessWidget {
  const VideoOsdPill({super.key, required this.text, this.icon});

  final String text;
  final String? icon;

  @override
  Widget build(BuildContext context) {
    return IgnorePointer(
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
        decoration: BoxDecoration(
          color: const Color(0xCC000000),
          borderRadius: BorderRadius.circular(20),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (icon != null) ...[
              PyxisIcon(icon!, size: 16, color: Colors.white),
              const SizedBox(width: 8),
            ],
            Text(
              text,
              style: const TextStyle(
                color: Colors.white,
                fontSize: 13,
                fontWeight: FontWeight.w500,
                fontFeatures: [FontFeature.tabularFigures()],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
