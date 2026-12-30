import 'dart:async';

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

/// Returns `true` when [key] is the Menu key of a TV remote or keyboard.
bool isTvMenuKey(LogicalKeyboardKey key) =>
    key == LogicalKeyboardKey.contextMenu;

/// How long OK is held for a card's menu.
const Duration kTvHoldDelay = Duration(milliseconds: 500);

/// Makes one press of Back go back one step.
///
/// The pages of the TV app go back when the key goes down. Flutter returns every
/// key event that the app did not handle to Android, which goes back when the key
/// comes up, so the same press would also close the next page or the app.
class TvBackKeyGuard {
  bool _handled = false;

  void attach() {
    FocusManager.instance.addEarlyKeyEventHandler(_beforeThePages);
    FocusManager.instance.addLateKeyEventHandler(_afterThePages);
  }

  void detach() {
    FocusManager.instance.removeEarlyKeyEventHandler(_beforeThePages);
    FocusManager.instance.removeLateKeyEventHandler(_afterThePages);
  }

  KeyEventResult _beforeThePages(KeyEvent event) {
    if (!isTvBackKey(event.logicalKey)) return KeyEventResult.ignored;
    if (event is KeyDownEvent) _handled = true;
    if (event is KeyUpEvent && _handled) {
      _handled = false;
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  /// Runs only if no page handled the key. Going back is left to Android then.
  KeyEventResult _afterThePages(KeyEvent event) {
    if (event is KeyDownEvent && isTvBackKey(event.logicalKey)) {
      _handled = false;
    }
    return KeyEventResult.ignored;
  }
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
    this.onMenu,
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

  /// OK was held, or the Menu key was pressed. With this, OK activates the card
  /// when it is released.
  final VoidCallback? onMenu;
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

  /// Runs while OK is held on this card.
  Timer? _hold;

  @override
  void dispose() {
    _hold?.cancel();
    super.dispose();
  }

  void _handleFocusChange(bool focused) {
    if (!focused) _hold?.cancel();
    if (_focused != focused) {
      setState(() => _focused = focused);
    }
    if (focused) {
      _scrollFocusedIntoView(context);
    }
    widget.onFocusChange?.call(focused);
  }

  KeyEventResult _handleKeyEvent(FocusNode node, KeyEvent event) {
    if (!widget.enabled || widget.onActivate == null) {
      return KeyEventResult.ignored;
    }
    if (widget.onMenu != null) return _handleKeyWithMenu(event);
    if (event is KeyDownEvent && isTvActivateKey(event.logicalKey)) {
      widget.onActivate!();
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  KeyEventResult _handleKeyWithMenu(KeyEvent event) {
    if (event is KeyDownEvent && isTvMenuKey(event.logicalKey)) {
      widget.onMenu!();
      return KeyEventResult.handled;
    }
    if (!isTvActivateKey(event.logicalKey)) return KeyEventResult.ignored;
    if (event is KeyDownEvent) {
      _hold?.cancel();
      _hold = Timer(kTvHoldDelay, () => widget.onMenu?.call());
    } else if (event is KeyUpEvent && (_hold?.isActive ?? false)) {
      _hold!.cancel();
      widget.onActivate!();
    }
    return KeyEventResult.handled;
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
          onLongPress: active ? widget.onMenu : null,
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
          if (focused) {
            _scrollFocusedIntoView(context);
          }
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

void _scrollFocusedIntoView(
  BuildContext context, {
  double alignment = 0.35,
}) {
  WidgetsBinding.instance.addPostFrameCallback((_) {
    if (!context.mounted) return;
    if (Scrollable.maybeOf(context) == null) return;
    Scrollable.ensureVisible(
      context,
      alignment: alignment,
      duration: const Duration(milliseconds: 160),
      curve: Curves.easeOutCubic,
    );
  });
}

/// Leanback-style two-stage TV text input.
///
/// Prevents the classic Android TV D-pad trap where scrolling past a `TextField`
/// immediately pops up the soft keyboard and dismissing the keyboard bounces
/// focus back to the top of the screen:
///
/// 1. **Browse mode (default):** D-pad Up/Down/Left/Right moves focus cleanly
///    across the outer container and smoothly scrolls it into view without
///    opening the on-screen keyboard.
/// 2. **Edit mode:** Pressing Select/Enter (or tapping) activates the inner
///    `TextField` and opens the IME / accepts Google TV Remote phone input.
///    Pressing Back, Done, or single-line Up/Down exits edit mode, hides the
///    IME, and keeps focus anchored on this field.
class TvTextField extends StatefulWidget {
  const TvTextField({
    super.key,
    this.fieldKey,
    required this.controller,
    required this.labelText,
    this.hintText,
    this.focusNode,
    this.enabled = true,
    this.obscureText = false,
    this.enableSuggestions = false,
    this.autocorrect = false,
    this.keyboardType,
    this.textInputAction = TextInputAction.done,
    this.maxLines = 1,
    this.minLines,
    this.autofocus = false,
    this.monospace = false,
    this.onChanged,
    this.onSubmitted,
  });

  final Key? fieldKey;
  final TextEditingController controller;
  final String labelText;
  final String? hintText;
  final FocusNode? focusNode;
  final bool enabled;
  final bool obscureText;
  final bool enableSuggestions;
  final bool autocorrect;
  final TextInputType? keyboardType;
  final TextInputAction textInputAction;
  final int maxLines;
  final int? minLines;
  final bool autofocus;
  final bool monospace;
  final ValueChanged<String>? onChanged;
  final ValueChanged<String>? onSubmitted;

  @override
  State<TvTextField> createState() => _TvTextFieldState();
}

class _TvTextFieldState extends State<TvTextField> with WidgetsBindingObserver {
  late final FocusNode _outerFocus;
  late final bool _ownsOuterFocus;
  late final FocusNode _innerFocus;

  bool _outerFocused = false;
  bool _editing = false;
  bool _imeWasVisible = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _ownsOuterFocus = widget.focusNode == null;
    _outerFocus = widget.focusNode ?? FocusNode(debugLabel: widget.labelText);
    _innerFocus = FocusNode(
      debugLabel: '${widget.labelText} (edit)',
      canRequestFocus: false,
      skipTraversal: true,
      onKeyEvent: _handleInnerKeyEvent,
    );
    _innerFocus.addListener(_onInnerFocusChanged);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _innerFocus.removeListener(_onInnerFocusChanged);
    _innerFocus.dispose();
    if (_ownsOuterFocus) {
      _outerFocus.dispose();
    }
    super.dispose();
  }

  double _currentBottomInset() {
    final views = WidgetsBinding.instance.platformDispatcher.views;
    if (views.isEmpty) return 0;
    return views.first.viewInsets.bottom;
  }

  @override
  void didChangeMetrics() {
    final inset = _currentBottomInset();
    if (_editing && inset > 0) {
      _imeWasVisible = true;
    } else if (_editing && _imeWasVisible && inset == 0) {
      // User dismissed Android TV's on-screen keyboard with Back: exit edit
      // mode and keep focus anchored on this field instead of bouncing to top.
      _imeWasVisible = false;
      _exitEditMode(restoreOuterFocus: true);
    }
  }

  void _onInnerFocusChanged() {
    if (!_innerFocus.hasFocus && _editing) {
      _imeWasVisible = false;
      _innerFocus.canRequestFocus = false;
      _innerFocus.skipTraversal = true;
      _outerFocus.canRequestFocus = widget.enabled;
      _outerFocus.skipTraversal = !widget.enabled;
      if (mounted) {
        setState(() => _editing = false);
      } else {
        _editing = false;
      }
      // If Android IME teardown dropped focus to nothing, anchor it back here.
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted || _editing) return;
        if (FocusManager.instance.primaryFocus == null && widget.enabled) {
          _outerFocus.requestFocus();
        }
      });
    }
  }

  void _enterEditMode() {
    if (!widget.enabled) return;
    _imeWasVisible = _currentBottomInset() > 0;
    _outerFocus.canRequestFocus = false;
    _outerFocus.skipTraversal = true;
    _innerFocus.canRequestFocus = true;
    _innerFocus.skipTraversal = false;
    if (!_editing) {
      setState(() => _editing = true);
    }
    _innerFocus.requestFocus();
    _scrollFocusedIntoView(context, alignment: 0.18);
  }

  void _exitEditMode({
    required bool restoreOuterFocus,
    TraversalDirection? thenMove,
  }) {
    _imeWasVisible = false;
    _innerFocus.canRequestFocus = false;
    _innerFocus.skipTraversal = true;
    _outerFocus.canRequestFocus = widget.enabled;
    _outerFocus.skipTraversal = !widget.enabled;
    if (_editing && mounted) {
      setState(() => _editing = false);
    } else {
      _editing = false;
    }
    if (restoreOuterFocus && mounted && widget.enabled) {
      _outerFocus.requestFocus();
      if (thenMove != null) {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (!mounted) return;
          _outerFocus.focusInDirection(thenMove);
        });
      }
    }
    SystemChannels.textInput.invokeMethod<void>('TextInput.hide');
  }

  KeyEventResult _handleOuterKeyEvent(FocusNode node, KeyEvent event) {
    if (!widget.enabled || _editing) return KeyEventResult.ignored;
    if (event is KeyDownEvent && isTvActivateKey(event.logicalKey)) {
      _enterEditMode();
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  KeyEventResult _handleInnerKeyEvent(FocusNode node, KeyEvent event) {
    if (!_editing || event is! KeyDownEvent) return KeyEventResult.ignored;
    final key = event.logicalKey;
    if (isTvBackKey(key)) {
      _exitEditMode(restoreOuterFocus: true);
      return KeyEventResult.handled;
    }
    if (widget.maxLines == 1 && key == LogicalKeyboardKey.arrowDown) {
      _exitEditMode(
        restoreOuterFocus: true,
        thenMove: TraversalDirection.down,
      );
      return KeyEventResult.handled;
    }
    if (widget.maxLines == 1 && key == LogicalKeyboardKey.arrowUp) {
      _exitEditMode(
        restoreOuterFocus: true,
        thenMove: TraversalDirection.up,
      );
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final highlighted = _editing || _outerFocused;
    final borderColor = _editing
        ? p.text
        : (_outerFocused ? p.accent : p.line);
    final borderWidth = highlighted ? 2.5 : 1.0;

    return Focus(
      focusNode: _outerFocus,
      autofocus: widget.autofocus,
      canRequestFocus: widget.enabled && !_editing,
      skipTraversal: !widget.enabled || _editing,
      onFocusChange: (focused) {
        if (_outerFocused != focused) {
          setState(() => _outerFocused = focused);
        }
        if (focused && !_editing) {
          _scrollFocusedIntoView(context);
        }
      },
      onKeyEvent: _handleOuterKeyEvent,
      child: AnimatedContainer(
        duration: const Duration(milliseconds: 120),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
        decoration: BoxDecoration(
          color: widget.enabled ? p.bg : p.panel.withValues(alpha: 0.5),
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: borderColor, width: borderWidth),
          boxShadow: highlighted
              ? [
                  BoxShadow(
                    color: p.accent.withValues(alpha: _editing ? 0.35 : 0.25),
                    blurRadius: 10,
                  ),
                ]
              : const [],
        ),
        child: Row(
          crossAxisAlignment: widget.maxLines > 1
              ? CrossAxisAlignment.start
              : CrossAxisAlignment.center,
          children: [
            Expanded(
              child: TextField(
                enableIMEPersonalizedLearning: false,
                key: widget.fieldKey,
                controller: widget.controller,
                focusNode: _innerFocus,
                enabled: widget.enabled,
                obscureText: widget.obscureText,
                enableSuggestions: widget.enableSuggestions,
                autocorrect: widget.autocorrect,
                keyboardType: widget.keyboardType,
                textInputAction: widget.textInputAction,
                maxLines: widget.maxLines,
                minLines: widget.minLines,
                style: TextStyle(
                  color: p.text,
                  fontSize: 16,
                  fontFamily: widget.monospace ? 'monospace' : null,
                ),
                onTap: _enterEditMode,
                onChanged: widget.onChanged,
                onSubmitted: (value) {
                  widget.onSubmitted?.call(value);
                  if (widget.textInputAction == TextInputAction.next) {
                    _exitEditMode(
                      restoreOuterFocus: true,
                      thenMove: TraversalDirection.down,
                    );
                  } else {
                    _exitEditMode(restoreOuterFocus: true);
                  }
                },
                decoration: InputDecoration(
                  labelText: widget.labelText,
                  hintText: widget.hintText,
                  border: InputBorder.none,
                  enabledBorder: InputBorder.none,
                  focusedBorder: InputBorder.none,
                  disabledBorder: InputBorder.none,
                  isDense: true,
                  contentPadding: const EdgeInsets.symmetric(vertical: 8),
                ),
              ),
            ),
            if (_outerFocused && !_editing && widget.enabled) ...[
              const SizedBox(width: 10),
              TvBadge(
                label: 'OK to edit',
                color: p.accent.withValues(alpha: 0.18),
                textColor: p.accent,
              ),
            ] else if (_editing) ...[
              const SizedBox(width: 10),
              TvBadge(
                label: 'Editing',
                color: p.panel2,
                textColor: p.text,
              ),
            ],
          ],
        ),
      ),
    );
  }
}
