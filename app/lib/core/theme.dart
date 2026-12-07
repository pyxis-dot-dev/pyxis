import 'package:flutter_svg/flutter_svg.dart';
import 'package:material_ui/material_ui.dart';

/// Pyxis high-contrast dark palette (ported directly from `crates/pyxis-app/ui/style.css`).
abstract final class PyxisColors {
  static const Color bg = Color(0xFF0F141E);
  static const Color panel = Color(0xFF171E2D);
  static const Color panel2 = Color(0xFF1F283B);
  static const Color line = Color(0xFF283248);
  static const Color text = Color(0xFFEDF0F7);
  static const Color muted = Color(0xFF939EB8);
  static const Color accent = Color(0xFF60A5FA);
  static const Color onAccent = Color(0xFF0B1220);
  static const Color danger = Color(0xFFF87171);
  static const Color warning = Color(0xFFFBBF24);
  static const Color success = Color(0xFF34D399);
  static const Color overlay = Color(0xDB0A0E16);
}

/// Pyxis surface theme presets (default dark slate vs. OLED true black).
enum PyxisSurfaceTheme { midnight, amoled }

/// Pyxis high-contrast accent presets (all WCAG AAA >= 7:1 against [PyxisColors.onAccent]).
enum PyxisAccentPreset { blue, emerald, violet, amber }

/// Concrete color tokens resolved for the active surface + accent preset.
class PyxisPalette extends ThemeExtension<PyxisPalette> {
  const PyxisPalette({
    required this.bg,
    required this.panel,
    required this.panel2,
    required this.line,
    required this.text,
    required this.muted,
    required this.accent,
    required this.onAccent,
    required this.danger,
    required this.warning,
    required this.success,
    required this.overlay,
  });

  final Color bg;
  final Color panel;
  final Color panel2;
  final Color line;
  final Color text;
  final Color muted;
  final Color accent;
  final Color onAccent;
  final Color danger;
  final Color warning;
  final Color success;
  final Color overlay;

  static Color accentColorFor(PyxisAccentPreset preset) => switch (preset) {
    PyxisAccentPreset.blue => const Color(0xFF60A5FA),
    PyxisAccentPreset.emerald => const Color(0xFF34D399),
    PyxisAccentPreset.violet => const Color(0xFFB794F4),
    PyxisAccentPreset.amber => const Color(0xFFFBBF24),
  };

  static String accentLabel(PyxisAccentPreset preset) => switch (preset) {
    PyxisAccentPreset.blue => 'Blue',
    PyxisAccentPreset.emerald => 'Emerald',
    PyxisAccentPreset.violet => 'Violet',
    PyxisAccentPreset.amber => 'Amber',
  };

  factory PyxisPalette.from({
    PyxisSurfaceTheme surface = PyxisSurfaceTheme.midnight,
    PyxisAccentPreset accent = PyxisAccentPreset.blue,
  }) {
    final accentColor = accentColorFor(accent);
    if (surface == PyxisSurfaceTheme.amoled) {
      return PyxisPalette(
        bg: const Color(0xFF000000),
        panel: const Color(0xFF0A0A0C),
        panel2: const Color(0xFF141418),
        line: const Color(0xFF24242A),
        text: const Color(0xFFF3F4F6),
        muted: const Color(0xFF9CA3AF),
        accent: accentColor,
        onAccent: PyxisColors.onAccent,
        danger: PyxisColors.danger,
        warning: PyxisColors.warning,
        success: PyxisColors.success,
        overlay: const Color(0xE6000000),
      );
    }
    return PyxisPalette(
      bg: PyxisColors.bg,
      panel: PyxisColors.panel,
      panel2: PyxisColors.panel2,
      line: PyxisColors.line,
      text: PyxisColors.text,
      muted: PyxisColors.muted,
      accent: accentColor,
      onAccent: PyxisColors.onAccent,
      danger: PyxisColors.danger,
      warning: PyxisColors.warning,
      success: PyxisColors.success,
      overlay: PyxisColors.overlay,
    );
  }

  static PyxisPalette of(BuildContext context) {
    return Theme.of(context).extension<PyxisPalette>() ??
        PyxisPalette.from();
  }

  @override
  PyxisPalette copyWith({
    Color? bg,
    Color? panel,
    Color? panel2,
    Color? line,
    Color? text,
    Color? muted,
    Color? accent,
    Color? onAccent,
    Color? danger,
    Color? warning,
    Color? success,
    Color? overlay,
  }) {
    return PyxisPalette(
      bg: bg ?? this.bg,
      panel: panel ?? this.panel,
      panel2: panel2 ?? this.panel2,
      line: line ?? this.line,
      text: text ?? this.text,
      muted: muted ?? this.muted,
      accent: accent ?? this.accent,
      onAccent: onAccent ?? this.onAccent,
      danger: danger ?? this.danger,
      warning: warning ?? this.warning,
      success: success ?? this.success,
      overlay: overlay ?? this.overlay,
    );
  }

  @override
  PyxisPalette lerp(ThemeExtension<PyxisPalette>? other, double t) {
    if (other is! PyxisPalette) return this;
    return PyxisPalette(
      bg: Color.lerp(bg, other.bg, t)!,
      panel: Color.lerp(panel, other.panel, t)!,
      panel2: Color.lerp(panel2, other.panel2, t)!,
      line: Color.lerp(line, other.line, t)!,
      text: Color.lerp(text, other.text, t)!,
      muted: Color.lerp(muted, other.muted, t)!,
      accent: Color.lerp(accent, other.accent, t)!,
      onAccent: Color.lerp(onAccent, other.onAccent, t)!,
      danger: Color.lerp(danger, other.danger, t)!,
      warning: Color.lerp(warning, other.warning, t)!,
      success: Color.lerp(success, other.success, t)!,
      overlay: Color.lerp(overlay, other.overlay, t)!,
    );
  }
}

/// Adaptive layout breakpoints shared across desktop and Android.
abstract final class PyxisBreakpoints {
  static const double mobileMax = 680;
  static const double tabletMax = 1024;

  static bool isMobile(BuildContext context) =>
      MediaQuery.sizeOf(context).width < mobileMax;

  static bool isDesktop(BuildContext context) =>
      MediaQuery.sizeOf(context).width >= tabletMax;
}

ThemeData buildPyxisTheme({
  PyxisSurfaceTheme surface = PyxisSurfaceTheme.midnight,
  PyxisAccentPreset accent = PyxisAccentPreset.blue,
}) {
  final p = PyxisPalette.from(surface: surface, accent: accent);
  final colorScheme = ColorScheme.dark(
    primary: p.accent,
    onPrimary: p.onAccent,
    secondary: p.accent,
    onSecondary: p.onAccent,
    surface: p.panel,
    onSurface: p.text,
    error: p.danger,
    onError: p.onAccent,
    outline: p.line,
  );

  return ThemeData(
    useMaterial3: true,
    brightness: Brightness.dark,
    colorScheme: colorScheme,
    extensions: [p],
    scaffoldBackgroundColor: p.bg,
    canvasColor: p.panel,
    cardColor: p.panel,
    dividerColor: p.line,
    appBarTheme: AppBarTheme(
      backgroundColor: p.bg,
      foregroundColor: p.text,
      elevation: 0,
      scrolledUnderElevation: 0,
    ),
    cardTheme: CardThemeData(
      color: p.panel,
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: BorderSide(color: p.line),
      ),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: p.panel,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: p.line),
      ),
    ),
    bottomSheetTheme: BottomSheetThemeData(
      backgroundColor: p.panel,
      surfaceTintColor: Colors.transparent,
      showDragHandle: true,
      dragHandleColor: p.muted.withValues(alpha: 0.45),
      shape: RoundedRectangleBorder(
        borderRadius: const BorderRadius.vertical(top: Radius.circular(18)),
        side: BorderSide(color: p.line),
      ),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: p.panel,
      contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      hintStyle: TextStyle(color: p.muted),
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: BorderSide(color: p.line),
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: BorderSide(color: p.line),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: BorderSide(color: p.accent, width: 1.6),
      ),
      errorBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: BorderSide(color: p.danger),
      ),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        backgroundColor: p.accent,
        foregroundColor: p.onAccent,
        textStyle: const TextStyle(fontWeight: FontWeight.w600),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: p.text,
        backgroundColor: p.panel,
        side: BorderSide(color: p.line),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(
        foregroundColor: p.accent,
      ),
    ),
    snackBarTheme: SnackBarThemeData(
      backgroundColor: p.panel2,
      contentTextStyle: TextStyle(color: p.text),
      behavior: SnackBarBehavior.floating,
    ),
    popupMenuTheme: PopupMenuThemeData(
      color: p.panel,
      surfaceTintColor: Colors.transparent,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: BorderSide(color: p.line),
      ),
    ),
    drawerTheme: DrawerThemeData(
      backgroundColor: p.panel,
      surfaceTintColor: Colors.transparent,
    ),
    segmentedButtonTheme: SegmentedButtonThemeData(
      style: ButtonStyle(
        backgroundColor: WidgetStateProperty.resolveWith((states) {
          if (states.contains(WidgetState.selected)) return p.accent;
          return p.panel2;
        }),
        foregroundColor: WidgetStateProperty.resolveWith((states) {
          if (states.contains(WidgetState.selected)) return p.onAccent;
          return p.text;
        }),
        side: WidgetStatePropertyAll(BorderSide(color: p.line)),
      ),
    ),
  );
}

/// Renders one of Pyxis's bundled Lucide SVG icons from `assets/icons/`.
class PyxisIcon extends StatelessWidget {
  const PyxisIcon(
    this.name, {
    super.key,
    this.size = 18,
    this.color,
  });

  final String name;
  final double size;
  final Color? color;

  @override
  Widget build(BuildContext context) {
    final tint =
        color ?? IconTheme.of(context).color ?? PyxisPalette.of(context).text;
    return SvgPicture.asset(
      'assets/icons/$name.svg',
      width: size,
      height: size,
      colorFilter: ColorFilter.mode(tint, BlendMode.srcIn),
    );
  }
}

/// Renders the Pyxis gem logo (`assets/logo-mark.svg`).
class PyxisLogo extends StatelessWidget {
  const PyxisLogo({super.key, this.size = 64});

  final double size;

  @override
  Widget build(BuildContext context) {
    return SvgPicture.asset(
      'assets/logo-mark.svg',
      width: size,
      height: size,
    );
  }
}
