import 'package:flutter_svg/flutter_svg.dart';
import 'package:material_ui/material_ui.dart';

/// Pyxis high-contrast dark palette (ported directly from `crates/pyxis-app/ui/style.css`).
///
/// Only used inside this file and the legacy contrast assertions: production
/// widgets resolve colors through [PyxisPalette.of].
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

/// How the app chooses between the dark and light surfaces.
enum PyxisThemeMode {
  dark('dark', 'Dark'),
  light('light', 'Light'),
  system('system', 'System');

  const PyxisThemeMode(this.id, this.label);

  final String id;
  final String label;

  static PyxisThemeMode? parse(String? text) {
    for (final mode in values) {
      if (mode.id == text) return mode;
    }
    return null;
  }
}

/// Curated dark surface palettes.
enum PyxisDarkSurface {
  midnight(
    'midnight',
    'Midnight Slate',
    'The original calm blue-black Pyxis surface.',
  ),
  amoled(
    'amoled',
    'AMOLED Pure Black',
    'True #000000 surfaces for OLED battery savings.',
  ),
  nord(
    'nord',
    'Nord Arctic',
    'Cool blue-grey, gentle on the eyes in a dark room.',
  ),
  graphite('graphite', 'Graphite', 'Neutral charcoal without any blue tint.');

  const PyxisDarkSurface(this.id, this.label, this.description);

  final String id;
  final String label;
  final String description;

  static PyxisDarkSurface? parse(String? text) {
    for (final surface in values) {
      if (surface.id == text) return surface;
    }
    return null;
  }
}

/// Backwards-compatible name for the old two-value surface enum. Existing
/// code can keep talking about Midnight and AMOLED through this alias.
typedef PyxisSurfaceTheme = PyxisDarkSurface;

/// Curated light surface palettes.
enum PyxisLightSurface {
  daylight(
    'daylight',
    'Daylight',
    'Crisp white panels on a soft blue-white background.',
  ),
  paper('paper', 'Warm Paper', 'Warm, low-glare paper tones for bright rooms.');

  const PyxisLightSurface(this.id, this.label, this.description);

  final String id;
  final String label;
  final String description;

  static PyxisLightSurface? parse(String? text) {
    for (final surface in values) {
      if (surface.id == text) return surface;
    }
    return null;
  }
}

/// Pyxis high-contrast accent presets. Every preset has a luminous shade for
/// dark surfaces and a deeper shade for light surfaces, so `onAccent` keeps
/// a WCAG AAA contrast ratio either way.
enum PyxisAccentPreset {
  blue('blue', 'Blue'),
  emerald('emerald', 'Emerald'),
  violet('violet', 'Violet'),
  amber('amber', 'Amber'),
  rose('rose', 'Rose'),
  teal('teal', 'Teal'),
  coral('coral', 'Coral');

  const PyxisAccentPreset(this.id, this.label);

  final String id;
  final String label;

  static PyxisAccentPreset? parse(String? text) {
    for (final preset in values) {
      if (preset.id == text) return preset;
    }
    return null;
  }

  /// The shade used on dark surfaces.
  Color get darkColor => switch (this) {
    PyxisAccentPreset.blue => const Color(0xFF60A5FA),
    PyxisAccentPreset.emerald => const Color(0xFF34D399),
    PyxisAccentPreset.violet => const Color(0xFFB794F4),
    PyxisAccentPreset.amber => const Color(0xFFFBBF24),
    PyxisAccentPreset.rose => const Color(0xFFFDA4AF),
    PyxisAccentPreset.teal => const Color(0xFF2DD4BF),
    PyxisAccentPreset.coral => const Color(0xFFFDBA74),
  };

  /// The deeper shade used on light surfaces.
  Color get lightColor => switch (this) {
    PyxisAccentPreset.blue => const Color(0xFF1E40AF),
    PyxisAccentPreset.emerald => const Color(0xFF065F46),
    PyxisAccentPreset.violet => const Color(0xFF5B21B6),
    PyxisAccentPreset.amber => const Color(0xFF78350F),
    PyxisAccentPreset.rose => const Color(0xFF9F1239),
    PyxisAccentPreset.teal => const Color(0xFF115E59),
    PyxisAccentPreset.coral => const Color(0xFF9A3412),
  };

  Color colorFor(Brightness brightness) =>
      brightness == Brightness.dark ? darkColor : lightColor;
}

/// How tightly the UI is spaced.
enum PyxisUiDensity {
  compact('compact', 'Compact', -2),
  comfortable('comfortable', 'Comfortable', 0),
  spacious('spacious', 'Spacious', 2);

  const PyxisUiDensity(this.id, this.label, this._densityValue);

  final String id;
  final String label;
  final double _densityValue;

  VisualDensity get visualDensity => VisualDensity(vertical: _densityValue);

  static PyxisUiDensity? parse(String? text) {
    for (final density in values) {
      if (density.id == text) return density;
    }
    return null;
  }
}

/// The text scaling preference.
enum PyxisTextScale {
  small('small', 'Small (92%)', 0.92),
  normal('normal', 'Normal (100%)', 1.0),
  large('large', 'Large (110%)', 1.10),
  xlarge('xlarge', 'Extra Large (120%)', 1.20);

  const PyxisTextScale(this.id, this.label, this.factor);

  final String id;
  final String label;
  final double factor;

  static PyxisTextScale? parse(String? text) {
    for (final scale in values) {
      if (scale.id == text) return scale;
    }
    return null;
  }
}

/// Concrete color tokens resolved for the active surface + accent preset.
class PyxisPalette extends ThemeExtension<PyxisPalette> {
  const PyxisPalette({
    required this.brightness,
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

  final Brightness brightness;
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

  bool get isDark => brightness == Brightness.dark;

  /// Default dark accent shade for [preset].
  static Color accentColorFor(
    PyxisAccentPreset preset, {
    Brightness brightness = Brightness.dark,
  }) => preset.colorFor(brightness);

  static String accentLabel(PyxisAccentPreset preset) => preset.label;

  /// WCAG 2.x contrast ratio between two opaque colors (1.0 .. 21.0).
  static double contrastRatio(Color a, Color b) {
    final la = a.computeLuminance();
    final lb = b.computeLuminance();
    final hi = la > lb ? la : lb;
    final lo = la > lb ? lb : la;
    return (hi + 0.05) / (lo + 0.05);
  }

  /// Picks whichever of the dark ink or white reads best on [accent].
  static Color bestOnAccent(Color accent) {
    const dark = Color(0xFF0B1220);
    const light = Color(0xFFFFFFFF);
    return contrastRatio(dark, accent) >= contrastRatio(light, accent)
        ? dark
        : light;
  }

  /// Parses `#RRGGBB` (case-insensitive); returns null for anything else.
  static Color? colorFromHex(String? text) {
    if (text == null) return null;
    final match = RegExp(r'^#([0-9a-fA-F]{6})$').firstMatch(text.trim());
    if (match == null) return null;
    return Color(0xFF000000 | int.parse(match.group(1)!, radix: 16));
  }

  factory PyxisPalette.from({
    Brightness brightness = Brightness.dark,
    PyxisDarkSurface darkSurface = PyxisDarkSurface.midnight,
    PyxisLightSurface lightSurface = PyxisLightSurface.daylight,
    PyxisAccentPreset accent = PyxisAccentPreset.blue,
    String? customAccentHex,
  }) {
    final custom = colorFromHex(customAccentHex);
    final accentColor = custom ?? accent.colorFor(brightness);
    final onAccent = custom != null
        ? bestOnAccent(accentColor)
        : (brightness == Brightness.dark
              ? PyxisColors.onAccent
              : const Color(0xFFFFFFFF));

    if (brightness == Brightness.light) {
      final light = switch (lightSurface) {
        PyxisLightSurface.daylight => _SurfaceTokens(
          bg: const Color(0xFFF8FAFC),
          panel: const Color(0xFFFFFFFF),
          panel2: const Color(0xFFF1F5F9),
          line: const Color(0xFFCBD5E1),
          text: const Color(0xFF0F172A),
          muted: const Color(0xFF475569),
          overlay: const Color(0xCC0F172A),
        ),
        PyxisLightSurface.paper => _SurfaceTokens(
          bg: const Color(0xFFFAF8F5),
          panel: const Color(0xFFFFFFFF),
          panel2: const Color(0xFFF2EFE9),
          line: const Color(0xFFD6D0C4),
          text: const Color(0xFF1C1917),
          muted: const Color(0xFF57534E),
          overlay: const Color(0xCC1C1917),
        ),
      };
      return PyxisPalette(
        brightness: brightness,
        bg: light.bg,
        panel: light.panel,
        panel2: light.panel2,
        line: light.line,
        text: light.text,
        muted: light.muted,
        accent: accentColor,
        onAccent: onAccent,
        danger: const Color(0xFFB91C1C),
        warning: const Color(0xFFB45309),
        success: const Color(0xFF047857),
        overlay: light.overlay,
      );
    }

    final dark = switch (darkSurface) {
      PyxisDarkSurface.midnight => _SurfaceTokens(
        bg: PyxisColors.bg,
        panel: PyxisColors.panel,
        panel2: PyxisColors.panel2,
        line: PyxisColors.line,
        text: PyxisColors.text,
        muted: PyxisColors.muted,
        overlay: PyxisColors.overlay,
      ),
      PyxisDarkSurface.amoled => _SurfaceTokens(
        bg: const Color(0xFF000000),
        panel: const Color(0xFF0A0A0C),
        panel2: const Color(0xFF141418),
        line: const Color(0xFF24242A),
        text: const Color(0xFFF3F4F6),
        muted: const Color(0xFF9CA3AF),
        overlay: const Color(0xE6000000),
      ),
      PyxisDarkSurface.nord => _SurfaceTokens(
        bg: const Color(0xFF1E2430),
        panel: const Color(0xFF262E3D),
        panel2: const Color(0xFF2E3849),
        line: const Color(0xFF3B465B),
        text: const Color(0xFFECEFF4),
        muted: const Color(0xFFA3B1C6),
        overlay: const Color(0xDB1E2430),
      ),
      PyxisDarkSurface.graphite => _SurfaceTokens(
        bg: const Color(0xFF161618),
        panel: const Color(0xFF1E1E21),
        panel2: const Color(0xFF27272B),
        line: const Color(0xFF36363C),
        text: const Color(0xFFF4F4F5),
        muted: const Color(0xFFA1A1AA),
        overlay: const Color(0xDB161618),
      ),
    };
    return PyxisPalette(
      brightness: brightness,
      bg: dark.bg,
      panel: dark.panel,
      panel2: dark.panel2,
      line: dark.line,
      text: dark.text,
      muted: dark.muted,
      accent: accentColor,
      onAccent: onAccent,
      danger: PyxisColors.danger,
      warning: PyxisColors.warning,
      success: PyxisColors.success,
      overlay: dark.overlay,
    );
  }

  static PyxisPalette of(BuildContext context) {
    return Theme.of(context).extension<PyxisPalette>() ?? PyxisPalette.from();
  }

  @override
  PyxisPalette copyWith({
    Brightness? brightness,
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
      brightness: brightness ?? this.brightness,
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
      brightness: t < 0.5 ? brightness : other.brightness,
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

/// The surface tokens shared by every dark and light palette.
class _SurfaceTokens {
  const _SurfaceTokens({
    required this.bg,
    required this.panel,
    required this.panel2,
    required this.line,
    required this.text,
    required this.muted,
    required this.overlay,
  });

  final Color bg;
  final Color panel;
  final Color panel2;
  final Color line;
  final Color text;
  final Color muted;
  final Color overlay;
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

/// Builds a complete [ThemeData] for one brightness/palette combination.
ThemeData buildPyxisTheme({
  Brightness brightness = Brightness.dark,
  PyxisDarkSurface darkSurface = PyxisDarkSurface.midnight,
  PyxisLightSurface lightSurface = PyxisLightSurface.daylight,
  PyxisAccentPreset accent = PyxisAccentPreset.blue,
  String? customAccentHex,
  PyxisUiDensity density = PyxisUiDensity.comfortable,
  bool reducedMotion = false,
}) {
  final p = PyxisPalette.from(
    brightness: brightness,
    darkSurface: darkSurface,
    lightSurface: lightSurface,
    accent: accent,
    customAccentHex: customAccentHex,
  );
  final isDark = brightness == Brightness.dark;
  final colorScheme = isDark
      ? ColorScheme.dark(
          primary: p.accent,
          onPrimary: p.onAccent,
          secondary: p.accent,
          onSecondary: p.onAccent,
          surface: p.panel,
          onSurface: p.text,
          error: p.danger,
          onError: p.onAccent,
          outline: p.line,
        )
      : ColorScheme.light(
          primary: p.accent,
          onPrimary: p.onAccent,
          secondary: p.accent,
          onSecondary: p.onAccent,
          surface: p.panel,
          onSurface: p.text,
          error: p.danger,
          onError: const Color(0xFFFFFFFF),
          outline: p.line,
        );

  return ThemeData(
    useMaterial3: true,
    brightness: brightness,
    colorScheme: colorScheme,
    extensions: [p],
    visualDensity: density.visualDensity,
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
      style: TextButton.styleFrom(foregroundColor: p.accent),
    ),
    iconTheme: IconThemeData(color: p.text),
    dividerTheme: DividerThemeData(color: p.line, thickness: 1, space: 1),
    // The default is the accent colour, and then every bar looks full.
    progressIndicatorTheme: ProgressIndicatorThemeData(
      color: p.accent,
      linearTrackColor: p.line,
    ),
    switchTheme: SwitchThemeData(
      thumbColor: WidgetStateProperty.resolveWith((states) {
        if (states.contains(WidgetState.selected)) return p.onAccent;
        return p.muted;
      }),
      trackColor: WidgetStateProperty.resolveWith((states) {
        if (states.contains(WidgetState.selected)) return p.accent;
        return p.panel2;
      }),
      trackOutlineColor: WidgetStatePropertyAll(p.line),
    ),
    checkboxTheme: CheckboxThemeData(
      fillColor: WidgetStateProperty.resolveWith((states) {
        return states.contains(WidgetState.selected) ? p.accent : null;
      }),
      checkColor: WidgetStatePropertyAll(p.onAccent),
      side: BorderSide(color: p.line),
    ),
    radioTheme: RadioThemeData(
      fillColor: WidgetStateProperty.resolveWith((states) {
        return states.contains(WidgetState.selected) ? p.accent : p.muted;
      }),
    ),
    chipTheme: ChipThemeData(
      backgroundColor: p.panel2,
      selectedColor: p.accent,
      disabledColor: p.panel,
      labelStyle: TextStyle(color: p.text),
      secondaryLabelStyle: TextStyle(color: p.onAccent),
      side: BorderSide(color: p.line),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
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
    pageTransitionsTheme: PageTransitionsTheme(
      builders: {
        for (final platform in TargetPlatform.values)
          platform: reducedMotion
              ? const _NoTransitionsBuilder()
              : const ZoomPageTransitionsBuilder(),
      },
    ),
  );
}

/// A page transition that shows the new page immediately (reduced motion).
class _NoTransitionsBuilder extends PageTransitionsBuilder {
  const _NoTransitionsBuilder();

  @override
  Widget buildTransitions<T>(
    PageRoute<T> route,
    BuildContext context,
    Animation<double> animation,
    Animation<double> secondaryAnimation,
    Widget child,
  ) {
    return child;
  }
}

/// Renders one of Pyxis's bundled Lucide SVG icons from `assets/icons/`.
class PyxisIcon extends StatelessWidget {
  const PyxisIcon(this.name, {super.key, this.size = 18, this.color});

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
    return SvgPicture.asset('assets/logo-mark.svg', width: size, height: size);
  }
}
