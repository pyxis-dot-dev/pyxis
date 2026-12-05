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

/// Adaptive layout breakpoints shared across desktop and Android.
abstract final class PyxisBreakpoints {
  static const double mobileMax = 680;
  static const double tabletMax = 1024;

  static bool isMobile(BuildContext context) =>
      MediaQuery.sizeOf(context).width < mobileMax;

  static bool isDesktop(BuildContext context) =>
      MediaQuery.sizeOf(context).width >= tabletMax;
}

ThemeData buildPyxisTheme() {
  const colorScheme = ColorScheme.dark(
    primary: PyxisColors.accent,
    onPrimary: PyxisColors.onAccent,
    secondary: PyxisColors.accent,
    onSecondary: PyxisColors.onAccent,
    surface: PyxisColors.panel,
    onSurface: PyxisColors.text,
    error: PyxisColors.danger,
    onError: PyxisColors.onAccent,
    outline: PyxisColors.line,
  );

  return ThemeData(
    useMaterial3: true,
    brightness: Brightness.dark,
    colorScheme: colorScheme,
    scaffoldBackgroundColor: PyxisColors.bg,
    canvasColor: PyxisColors.panel,
    cardColor: PyxisColors.panel,
    dividerColor: PyxisColors.line,
    appBarTheme: const AppBarTheme(
      backgroundColor: PyxisColors.bg,
      foregroundColor: PyxisColors.text,
      elevation: 0,
      scrolledUnderElevation: 0,
    ),
    cardTheme: CardThemeData(
      color: PyxisColors.panel,
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: const BorderSide(color: PyxisColors.line),
      ),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: PyxisColors.panel,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: const BorderSide(color: PyxisColors.line),
      ),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: PyxisColors.panel,
      contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      hintStyle: const TextStyle(color: PyxisColors.muted),
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: const BorderSide(color: PyxisColors.line),
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: const BorderSide(color: PyxisColors.line),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: const BorderSide(color: PyxisColors.accent, width: 1.6),
      ),
      errorBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: const BorderSide(color: PyxisColors.danger),
      ),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        backgroundColor: PyxisColors.accent,
        foregroundColor: PyxisColors.onAccent,
        textStyle: const TextStyle(fontWeight: FontWeight.w600),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: PyxisColors.text,
        backgroundColor: PyxisColors.panel,
        side: const BorderSide(color: PyxisColors.line),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(
        foregroundColor: PyxisColors.accent,
      ),
    ),
    snackBarTheme: const SnackBarThemeData(
      backgroundColor: PyxisColors.panel2,
      contentTextStyle: TextStyle(color: PyxisColors.text),
      behavior: SnackBarBehavior.floating,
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
    final tint = color ?? IconTheme.of(context).color ?? PyxisColors.text;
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
