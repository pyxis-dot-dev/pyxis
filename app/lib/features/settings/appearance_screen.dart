import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';

/// The full Appearance & Theme editor: live preview, surface palettes,
/// accent colors (curated + custom hex), density, text size, and motion.
class AppearanceScreen extends StatefulWidget {
  const AppearanceScreen({super.key, required this.app});

  final PyxisAppController app;

  @override
  State<AppearanceScreen> createState() => _AppearanceScreenState();
}

class _AppearanceScreenState extends State<AppearanceScreen> {
  final TextEditingController _hexCtrl = TextEditingController();
  PyxisUiErrorLike? _hexError;

  PyxisAppController get app => widget.app;

  @override
  void initState() {
    super.initState();
    _hexCtrl.text = app.customAccentHex ?? '';
  }

  @override
  void dispose() {
    _hexCtrl.dispose();
    super.dispose();
  }

  Brightness _resolvedBrightness(BuildContext context) {
    return switch (app.themeMode) {
      PyxisThemeMode.dark => Brightness.dark,
      PyxisThemeMode.light => Brightness.light,
      PyxisThemeMode.system => MediaQuery.platformBrightnessOf(context),
    };
  }

  static String _normalizeHexInput(String raw) {
    final trimmed = raw.trim();
    if (RegExp(r'^[0-9a-fA-F]{6}$').hasMatch(trimmed)) {
      return '#$trimmed';
    }
    return trimmed;
  }

  void _applyHex() {
    final normalized = _normalizeHexInput(_hexCtrl.text);
    final ok = app.setCustomAccentHex(normalized);
    setState(() {
      if (!ok) {
        _hexError = const PyxisUiErrorLike(
          'Enter a color as #RRGGBB, for example #60A5FA.',
        );
      } else {
        _hexError = null;
        _hexCtrl.text = app.customAccentHex ?? '';
      }
    });
  }

  void _clearHex() {
    app.setCustomAccentHex(null);
    setState(() {
      _hexError = null;
      _hexCtrl.text = '';
    });
  }

  void _reset() {
    app.resetAppearanceToDefaults();
    setState(() {
      _hexError = null;
      _hexCtrl.text = '';
    });
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: app,
      builder: (context, _) {
        final brightness = _resolvedBrightness(context);
        final previewTheme = buildPyxisTheme(
          brightness: brightness,
          darkSurface: app.darkSurface,
          lightSurface: app.lightSurface,
          accent: app.accentPreset,
          customAccentHex: app.customAccentHex,
          density: app.uiDensity,
          reducedMotion: app.reducedMotion,
        );
        return Scaffold(
          appBar: AppBar(title: const Text('Appearance & Theme')),
          body: ListView(
            padding: const EdgeInsets.all(20),
            children: [
              _LivePreview(theme: previewTheme),
              const SizedBox(height: 20),
              const _SectionTitle('Theme Mode'),
              Wrap(
                spacing: 8,
                children: [
                  for (final mode in PyxisThemeMode.values)
                    ChoiceChip(
                      label: Text(mode.label),
                      selected: app.themeMode == mode,
                      onSelected: (_) => app.setThemeMode(mode),
                    ),
                ],
              ),
              if (app.themeMode == PyxisThemeMode.system)
                Padding(
                  padding: const EdgeInsets.only(top: 8),
                  child: Text(
                    'Following the operating system: currently ${brightness == Brightness.dark ? 'dark' : 'light'}.',
                    style: TextStyle(
                      fontSize: 12,
                      color: PyxisPalette.of(context).muted,
                    ),
                  ),
                ),
              const SizedBox(height: 20),
              const _SectionTitle('Dark Surface Palette'),
              if (brightness == Brightness.light)
                Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Text(
                    'Applies when Pyxis is in Dark mode (currently previewing Light mode).',
                    style: TextStyle(
                      fontSize: 12,
                      color: PyxisPalette.of(context).muted,
                    ),
                  ),
                ),
              _SurfaceGrid(
                children: [
                  for (final surface in PyxisDarkSurface.values)
                    _SurfaceChoice(
                      label: surface.label,
                      description: surface.description,
                      selected: app.darkSurface == surface,
                      palette: PyxisPalette.from(
                        brightness: Brightness.dark,
                        darkSurface: surface,
                        accent: app.accentPreset,
                        customAccentHex: app.customAccentHex,
                      ),
                      onTap: () => app.setDarkSurface(surface),
                    ),
                ],
              ),
              const SizedBox(height: 20),
              const _SectionTitle('Light Surface Palette'),
              if (brightness == Brightness.dark)
                Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Text(
                    'Applies when Pyxis is in Light mode (currently previewing Dark mode).',
                    style: TextStyle(
                      fontSize: 12,
                      color: PyxisPalette.of(context).muted,
                    ),
                  ),
                ),
              _SurfaceGrid(
                children: [
                  for (final surface in PyxisLightSurface.values)
                    _SurfaceChoice(
                      label: surface.label,
                      description: surface.description,
                      selected: app.lightSurface == surface,
                      palette: PyxisPalette.from(
                        brightness: Brightness.light,
                        lightSurface: surface,
                        accent: app.accentPreset,
                        customAccentHex: app.customAccentHex,
                      ),
                      onTap: () => app.setLightSurface(surface),
                    ),
                ],
              ),
              const SizedBox(height: 20),
              const _SectionTitle('Accent Color'),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  for (final preset in PyxisAccentPreset.values)
                    ChoiceChip(
                      avatar: Container(
                        width: 14,
                        height: 14,
                        decoration: BoxDecoration(
                          color: preset.colorFor(brightness),
                          shape: BoxShape.circle,
                        ),
                      ),
                      label: Text(preset.label),
                      selected:
                          app.accentPreset == preset &&
                          app.customAccentHex == null,
                      onSelected: (_) {
                        app.setAccentPreset(preset);
                        // The preset clears the custom color, so drop any
                        // stale hex text too — otherwise the preview dot and
                        // contrast badge would keep describing the old value.
                        setState(() {
                          _hexError = null;
                          _hexCtrl.clear();
                        });
                      },
                    ),
                ],
              ),
              const SizedBox(height: 16),
              _CustomHexRow(
                controller: _hexCtrl,
                currentHex: app.customAccentHex,
                error: _hexError?.message,
                onChanged: (_) => setState(() => _hexError = null),
                onApply: _applyHex,
                onClear: _clearHex,
              ),
              const SizedBox(height: 20),
              const _SectionTitle('Layout & Accessibility'),
              Text(
                'UI density',
                style: TextStyle(
                  fontSize: 13,
                  color: PyxisPalette.of(context).muted,
                ),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                children: [
                  for (final density in PyxisUiDensity.values)
                    ChoiceChip(
                      label: Text(density.label),
                      selected: app.uiDensity == density,
                      onSelected: (_) => app.setUiDensity(density),
                    ),
                ],
              ),
              const SizedBox(height: 16),
              Text(
                'Text size',
                style: TextStyle(
                  fontSize: 13,
                  color: PyxisPalette.of(context).muted,
                ),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  for (final scale in PyxisTextScale.values)
                    ChoiceChip(
                      label: Text(scale.label),
                      selected: app.textScale == scale,
                      onSelected: (_) => app.setTextScale(scale),
                    ),
                ],
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: const Text('Reduce motion'),
                subtitle: const Text(
                  'Minimize page, Hero, and fade transitions.',
                ),
                value: app.reducedMotion,
                onChanged: app.setReducedMotion,
              ),
              const SizedBox(height: 8),
              Align(
                alignment: Alignment.centerLeft,
                child: OutlinedButton.icon(
                  onPressed: _reset,
                  icon: const PyxisIcon('rotate-ccw'),
                  label: const Text('Reset appearance to defaults'),
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}

/// A tiny error value so the screen doesn't depend on the full error type.
class PyxisUiErrorLike {
  const PyxisUiErrorLike(this.message);

  final String message;
}

class _SectionTitle extends StatelessWidget {
  const _SectionTitle(this.text);

  final String text;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: Text(
        text,
        style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
      ),
    );
  }
}

class _SurfaceGrid extends StatelessWidget {
  const _SurfaceGrid({required this.children});

  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, constraints) {
        final twoColumns = constraints.maxWidth > 520;
        final width = twoColumns
            ? (constraints.maxWidth - 12) / 2
            : constraints.maxWidth;
        return Wrap(
          spacing: 12,
          runSpacing: 12,
          children: [
            for (final child in children) SizedBox(width: width, child: child),
          ],
        );
      },
    );
  }
}

class _SurfaceChoice extends StatelessWidget {
  const _SurfaceChoice({
    required this.label,
    required this.description,
    required this.selected,
    required this.palette,
    required this.onTap,
  });

  final String label;
  final String description;
  final bool selected;
  final PyxisPalette palette;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(10),
      child: Container(
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: p.panel,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(
            color: selected ? p.accent : p.line,
            width: selected ? 2 : 1,
          ),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    label,
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  ),
                ),
                if (selected)
                  Icon(Icons.check_circle, size: 18, color: p.accent),
              ],
            ),
            const SizedBox(height: 8),
            Row(
              children: [
                _Dot(color: palette.bg),
                _Dot(color: palette.panel),
                _Dot(color: palette.panel2),
                _Dot(color: palette.text),
                _Dot(color: palette.accent),
              ],
            ),
            const SizedBox(height: 8),
            Text(description, style: TextStyle(fontSize: 12, color: p.muted)),
          ],
        ),
      ),
    );
  }
}

class _Dot extends StatelessWidget {
  const _Dot({required this.color});

  final Color color;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: 16,
      height: 16,
      margin: const EdgeInsets.only(right: 5),
      decoration: BoxDecoration(
        color: color,
        shape: BoxShape.circle,
        border: Border.all(color: PyxisPalette.of(context).line),
      ),
    );
  }
}

class _CustomHexRow extends StatelessWidget {
  const _CustomHexRow({
    required this.controller,
    required this.currentHex,
    required this.error,
    required this.onChanged,
    required this.onApply,
    required this.onClear,
  });

  final TextEditingController controller;
  final String? currentHex;
  final String? error;
  final ValueChanged<String> onChanged;
  final VoidCallback onApply;
  final VoidCallback onClear;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final raw = controller.text.trim();
    final candidate = RegExp(r'^[0-9a-fA-F]{6}$').hasMatch(raw) ? '#$raw' : raw;
    final typed = PyxisPalette.colorFromHex(candidate);
    final active = typed ?? PyxisPalette.colorFromHex(currentHex);
    final onAccent = active == null ? null : PyxisPalette.bestOnAccent(active);
    final buttonRatio = active == null || onAccent == null
        ? null
        : PyxisPalette.contrastRatio(onAccent, active);
    final bgRatio = active == null
        ? null
        : PyxisPalette.contrastRatio(active, p.bg);
    final panelRatio = active == null
        ? null
        : PyxisPalette.contrastRatio(active, p.panel);
    final surfaceRatio = bgRatio == null || panelRatio == null
        ? null
        : (bgRatio < panelRatio ? bgRatio : panelRatio);
    final ratio = buttonRatio == null || surfaceRatio == null
        ? null
        : (buttonRatio < surfaceRatio ? buttonRatio : surfaceRatio);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Expanded(
              child: TextField(
                enableIMEPersonalizedLearning: false,
                controller: controller,
                decoration: InputDecoration(
                  labelText: 'Custom accent (#RRGGBB)',
                  errorText: error,
                  prefixIcon: active == null
                      ? null
                      : Padding(
                          padding: const EdgeInsets.all(12),
                          child: _Dot(color: active),
                        ),
                ),
                onSubmitted: (_) => onApply(),
                onChanged: onChanged,
              ),
            ),
            const SizedBox(width: 8),
            FilledButton(onPressed: onApply, child: const Text('Apply')),
            const SizedBox(width: 8),
            OutlinedButton(onPressed: onClear, child: const Text('Clear')),
          ],
        ),
        const SizedBox(height: 8),
        if (ratio != null && buttonRatio != null && surfaceRatio != null)
          Wrap(
            spacing: 8,
            runSpacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  // The palette's status tokens stay readable on both the
                  // dark and the light surface (the light-mode-only shades
                  // were near-invisible on Midnight/AMOLED/Graphite).
                  color: _badgeColor(ratio, p).withValues(alpha: 0.16),
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(color: _badgeColor(ratio, p)),
                ),
                child: Text(
                  'Contrast ${ratio.toStringAsFixed(1)}:1 (${_badge(ratio)})',
                  style: TextStyle(fontSize: 12, color: _badgeColor(ratio, p)),
                ),
              ),
              Text(
                'On surface ${surfaceRatio.toStringAsFixed(1)}:1 · Button text ${buttonRatio.toStringAsFixed(1)}:1',
                style: TextStyle(fontSize: 11.5, color: p.muted),
              ),
              if (currentHex == null)
                Text(
                  'Preset color active',
                  style: TextStyle(fontSize: 12, color: p.muted),
                ),
            ],
          ),
      ],
    );
  }

  static String _badge(double ratio) {
    if (ratio >= 7.0) return 'AAA';
    if (ratio >= 4.5) return 'AA';
    return 'Low contrast';
  }

  static Color _badgeColor(double ratio, PyxisPalette p) {
    if (ratio >= 7.0) return p.success;
    if (ratio >= 4.5) return p.warning;
    return p.danger;
  }
}

class _LivePreview extends StatelessWidget {
  const _LivePreview({required this.theme});

  final ThemeData theme;

  @override
  Widget build(BuildContext context) {
    final palette = theme.extension<PyxisPalette>()!;
    // No MediaQuery textScaler here: the preview already inherits
    // systemScale * textScaleFactor from main.dart's MaterialApp.builder —
    // multiplying again would render the preview at textScaleFactor squared.
    return Theme(
      data: theme,
      child: Container(
        key: const ValueKey('appearance-live-preview'),
        decoration: BoxDecoration(
          color: palette.bg,
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: palette.line),
        ),
        clipBehavior: Clip.antiAlias,
        child: Column(
          children: [
            Container(
              height: 34,
              padding: const EdgeInsets.symmetric(horizontal: 12),
              decoration: BoxDecoration(
                color: palette.panel,
                border: Border(bottom: BorderSide(color: palette.line)),
              ),
              child: Row(
                children: [
                  Container(
                    width: 8,
                    height: 8,
                    decoration: BoxDecoration(
                      color: palette.accent,
                      shape: BoxShape.circle,
                    ),
                  ),
                  const SizedBox(width: 6),
                  Container(
                    width: 8,
                    height: 8,
                    decoration: BoxDecoration(
                      color: palette.muted,
                      shape: BoxShape.circle,
                    ),
                  ),
                  const SizedBox(width: 12),
                  Text(
                    'Pyxis',
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: palette.text,
                    ),
                  ),
                ],
              ),
            ),
            Padding(
              padding: const EdgeInsets.all(12),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Container(
                    width: 112,
                    padding: const EdgeInsets.all(8),
                    decoration: BoxDecoration(
                      color: palette.panel,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: palette.line),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        _SidebarRow(color: palette.accent, label: 'Photos'),
                        const SizedBox(height: 6),
                        _SidebarRow(color: palette.muted, label: 'Videos'),
                        const SizedBox(height: 6),
                        _SidebarRow(color: palette.muted, label: 'Documents'),
                      ],
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Container(
                          padding: const EdgeInsets.all(10),
                          decoration: BoxDecoration(
                            color: palette.panel,
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(color: palette.line),
                          ),
                          child: Row(
                            children: [
                              Container(
                                width: 28,
                                height: 28,
                                decoration: BoxDecoration(
                                  color: palette.panel2,
                                  borderRadius: BorderRadius.circular(6),
                                  border: Border.all(color: palette.line),
                                ),
                                child: Icon(
                                  Icons.image_outlined,
                                  size: 16,
                                  color: palette.accent,
                                ),
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(
                                      'holiday-photo.jpg',
                                      style: TextStyle(
                                        fontSize: 12,
                                        fontWeight: FontWeight.w600,
                                        color: palette.text,
                                      ),
                                    ),
                                    Text(
                                      '2.4 MB · 12 Jun',
                                      style: TextStyle(
                                        fontSize: 11,
                                        color: palette.muted,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ],
                          ),
                        ),
                        const SizedBox(height: 10),
                        Row(
                          children: [
                            FilledButton(
                              onPressed: () {},
                              child: const Text('Open'),
                            ),
                            const SizedBox(width: 8),
                            Chip(
                              label: Text(
                                'Sample',
                                style: TextStyle(color: palette.text),
                              ),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _SidebarRow extends StatelessWidget {
  const _SidebarRow({required this.color, required this.label});

  final Color color;
  final String label;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Container(
          width: 6,
          height: 6,
          decoration: BoxDecoration(color: color, shape: BoxShape.circle),
        ),
        const SizedBox(width: 6),
        Flexible(
          child: Text(
            label,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(fontSize: 10, color: color),
          ),
        ),
      ],
    );
  }
}
