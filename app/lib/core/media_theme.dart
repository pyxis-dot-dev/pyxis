import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';

/// Wraps a full-screen media viewer (photo viewer, video player) in a DARK
/// Pyxis theme.
///
/// Those screens keep their black backdrop in every theme on purpose — but
/// their HUD text and icons resolve colors from the surrounding theme, which
/// in Light mode is dark-on-black and unreadable. This widget pins them to
/// the user's dark palette regardless of the app's current brightness, and
/// tells Android to draw light status-bar icons over the black backdrop.
///
/// The [ThemeData] is cached and only rebuilt when the user's dark palette
/// actually changes, so the viewer's frequent HUD/drag rebuilds never
/// re-notify the whole theme-dependent subtree.
class PyxisMediaDarkTheme extends StatefulWidget {
  const PyxisMediaDarkTheme({
    super.key,
    required this.app,
    required this.child,
  });

  final PyxisAppController app;
  final Widget child;

  @override
  State<PyxisMediaDarkTheme> createState() => _PyxisMediaDarkThemeState();
}

class _PyxisMediaDarkThemeState extends State<PyxisMediaDarkTheme> {
  late ThemeData _theme;

  @override
  void initState() {
    super.initState();
    _theme = _buildTheme();
  }

  @override
  void didUpdateWidget(PyxisMediaDarkTheme oldWidget) {
    super.didUpdateWidget(oldWidget);
    final app = widget.app;
    final old = oldWidget.app;
    if (old.darkSurface != app.darkSurface ||
        old.accentPreset != app.accentPreset ||
        old.customAccentHex != app.customAccentHex ||
        old.uiDensity != app.uiDensity ||
        old.reducedMotion != app.reducedMotion) {
      _theme = _buildTheme();
    }
  }

  ThemeData _buildTheme() => buildPyxisTheme(
    brightness: Brightness.dark,
    darkSurface: widget.app.darkSurface,
    accent: widget.app.accentPreset,
    customAccentHex: widget.app.customAccentHex,
    density: widget.app.uiDensity,
    reducedMotion: widget.app.reducedMotion,
  );

  @override
  Widget build(BuildContext context) {
    return AnnotatedRegion<SystemUiOverlayStyle>(
      value: SystemUiOverlayStyle.light,
      child: Theme(data: _theme, child: widget.child),
    );
  }
}
