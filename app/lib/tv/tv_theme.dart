import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/theme.dart';

/// Standard 10-foot TV overscan safe margins (5% horizontal & vertical at 1080p).
const EdgeInsets kTvOverscanPadding = EdgeInsets.symmetric(
  horizontal: 48,
  vertical: 27,
);

/// Returns `true` when [key] is a standard TV D-pad or gamepad confirm key.
bool isTvActivateKey(LogicalKeyboardKey key) {
  return key == LogicalKeyboardKey.select ||
      key == LogicalKeyboardKey.enter ||
      key == LogicalKeyboardKey.numpadEnter ||
      key == LogicalKeyboardKey.gameButtonA;
}

/// Returns `true` when [key] is a TV Back / Escape / gamepad B key.
bool isTvBackKey(LogicalKeyboardKey key) {
  return key == LogicalKeyboardKey.goBack ||
      key == LogicalKeyboardKey.escape ||
      key == LogicalKeyboardKey.browserBack ||
      key == LogicalKeyboardKey.gameButtonB;
}

/// Root scaffold that enforces TV overscan safe margins and spatial traversal.
class TvOverscanScaffold extends StatelessWidget {
  const TvOverscanScaffold({
    super.key,
    required this.body,
    this.padding = kTvOverscanPadding,
    this.backgroundColor,
  });

  final Widget body;
  final EdgeInsets padding;
  final Color? backgroundColor;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Scaffold(
      backgroundColor: backgroundColor ?? p.bg,
      body: SafeArea(
        child: Padding(
          padding: padding,
          child: FocusTraversalGroup(
            policy: ReadingOrderTraversalPolicy(),
            child: body,
          ),
        ),
      ),
    );
  }
}

/// High-contrast 10-foot focusable card with 3 px accent ring and subtle 1.03x
/// scale on D-pad focus. Never relies on pointer hover.
class TvFocusableCard extends StatefulWidget {
  const TvFocusableCard({
    super.key,
    required this.child,
    this.onActivate,
    this.focusNode,
    this.autofocus = false,
    this.selected = false,
    this.enabled = true,
    this.padding = const EdgeInsets.all(16),
    this.borderRadius = 12,
    this.backgroundColor,
    this.semanticLabel,
    this.onFocusChange,
  });

  final Widget child;
  final VoidCallback? onActivate;
  final FocusNode? focusNode;
  final bool autofocus;
  final bool selected;
  final bool enabled;
  final EdgeInsetsGeometry padding;
  final double borderRadius;
  final Color? backgroundColor;
  final String? semanticLabel;
  final ValueChanged<bool>? onFocusChange;

  @override
  State<TvFocusableCard> createState() => _TvFocusableCardState();
}

class _TvFocusableCardState extends State<TvFocusableCard> {
  bool _focused = false;

  void _handleFocusChange(bool focused) {
    if (_focused != focused) {
      setState(() => _focused = focused);
    }
    widget.onFocusChange?.call(focused);
  }

  KeyEventResult _handleKeyEvent(FocusNode node, KeyEvent event) {
    if (!widget.enabled || widget.onActivate == null) {
      return KeyEventResult.ignored;
    }
    if (event is KeyDownEvent && isTvActivateKey(event.logicalKey)) {
      widget.onActivate!();
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final active = widget.enabled && widget.onActivate != null;
    final borderColor = _focused
        ? p.accent
        : (widget.selected ? p.accent.withValues(alpha: 0.7) : p.line);
    final borderWidth = _focused ? 3.0 : (widget.selected ? 2.0 : 1.0);
    final bg =
        widget.backgroundColor ??
        (widget.selected ? p.panel2 : p.panel);

    return Semantics(
      button: active,
      enabled: widget.enabled,
      selected: widget.selected,
      label: widget.semanticLabel,
      child: Focus(
        focusNode: widget.focusNode,
        autofocus: widget.autofocus,
        canRequestFocus: widget.enabled,
        onFocusChange: _handleFocusChange,
        onKeyEvent: _handleKeyEvent,
        child: GestureDetector(
          onTap: active ? widget.onActivate : null,
          behavior: HitTestBehavior.opaque,
          child: AnimatedScale(
            scale: _focused ? 1.03 : 1.0,
            duration: const Duration(milliseconds: 120),
            curve: Curves.easeOutCubic,
            child: AnimatedContainer(
              duration: const Duration(milliseconds: 120),
              padding: widget.padding,
              decoration: BoxDecoration(
                color: widget.enabled ? bg : bg.withValues(alpha: 0.55),
                borderRadius: BorderRadius.circular(widget.borderRadius),
                border: Border.all(color: borderColor, width: borderWidth),
                boxShadow: _focused
                    ? [
                        BoxShadow(
                          color: p.accent.withValues(alpha: 0.3),
                          blurRadius: 14,
                          spreadRadius: 1,
                        ),
                      ]
                    : const [],
              ),
              child: widget.child,
            ),
          ),
        ),
      ),
    );
  }
}

enum TvActionVariant { primary, secondary, danger }

/// D-pad focusable 10-foot button with a 3 px [PyxisPalette.accent] focus ring.
class TvActionButton extends StatefulWidget {
  const TvActionButton({
    super.key,
    required this.label,
    required this.onPressed,
    this.icon,
    this.variant = TvActionVariant.secondary,
    this.focusNode,
    this.autofocus = false,
    this.selected = false,
    this.compact = false,
  });

  final String label;
  final VoidCallback? onPressed;
  final String? icon;
  final TvActionVariant variant;
  final FocusNode? focusNode;
  final bool autofocus;
  final bool selected;
  final bool compact;

  @override
  State<TvActionButton> createState() => _TvActionButtonState();
}

class _TvActionButtonState extends State<TvActionButton> {
  bool _focused = false;

  KeyEventResult _handleKeyEvent(FocusNode node, KeyEvent event) {
    if (widget.onPressed == null) return KeyEventResult.ignored;
    if (event is KeyDownEvent && isTvActivateKey(event.logicalKey)) {
      widget.onPressed!();
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final enabled = widget.onPressed != null;

    final Color bg;
    final Color fg;
    final Color idleBorder;
    switch (widget.variant) {
      case TvActionVariant.primary:
        bg = p.accent;
        fg = p.onAccent;
        idleBorder = p.accent;
      case TvActionVariant.danger:
        bg = p.danger.withValues(alpha: 0.18);
        fg = p.danger;
        idleBorder = p.danger.withValues(alpha: 0.65);
      case TvActionVariant.secondary:
        bg = widget.selected ? p.panel2 : p.panel;
        fg = p.text;
        idleBorder = widget.selected ? p.accent : p.line;
    }

    final borderColor = _focused
        ? (widget.variant == TvActionVariant.primary ? p.text : p.accent)
        : idleBorder;
    final borderWidth = _focused ? 3.0 : (widget.selected ? 2.0 : 1.0);

    return Semantics(
      button: true,
      enabled: enabled,
      label: widget.label,
      child: Focus(
        focusNode: widget.focusNode,
        autofocus: widget.autofocus,
        canRequestFocus: enabled,
        onFocusChange: (focused) {
          if (_focused != focused) setState(() => _focused = focused);
        },
        onKeyEvent: _handleKeyEvent,
        child: GestureDetector(
          onTap: widget.onPressed,
          behavior: HitTestBehavior.opaque,
          child: AnimatedScale(
            scale: _focused ? 1.03 : 1.0,
            duration: const Duration(milliseconds: 120),
            curve: Curves.easeOutCubic,
            child: Opacity(
              opacity: enabled ? 1.0 : 0.45,
              child: AnimatedContainer(
                duration: const Duration(milliseconds: 120),
                padding: EdgeInsets.symmetric(
                  horizontal: widget.compact ? 14 : 20,
                  vertical: widget.compact ? 10 : 13,
                ),
                decoration: BoxDecoration(
                  color: bg,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: borderColor, width: borderWidth),
                  boxShadow: _focused
                      ? [
                          BoxShadow(
                            color: p.accent.withValues(alpha: 0.32),
                            blurRadius: 12,
                          ),
                        ]
                      : const [],
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    if (widget.icon != null) ...[
                      PyxisIcon(widget.icon!, size: 18, color: fg),
                      const SizedBox(width: 8),
                    ],
                    Text(
                      widget.label,
                      style: TextStyle(
                        color: fg,
                        fontWeight: FontWeight.w600,
                        fontSize: widget.compact ? 14 : 16,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Compact high-contrast pill badge for TV cards and headers.
class TvBadge extends StatelessWidget {
  const TvBadge({
    super.key,
    required this.label,
    this.color,
    this.textColor,
  });

  final String label;
  final Color? color;
  final Color? textColor;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final bg = color ?? p.panel2;
    final fg = textColor ?? p.text;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: fg.withValues(alpha: 0.3)),
      ),
      child: Text(
        label,
        style: TextStyle(
          color: fg,
          fontSize: 12,
          fontWeight: FontWeight.w700,
          letterSpacing: 0.3,
        ),
      ),
    );
  }
}
