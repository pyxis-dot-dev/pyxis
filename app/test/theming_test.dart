import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/settings/appearance_screen.dart';

import 'fake_backend.dart';

/// A [FakePyxisBackend] whose `saveSettings` blocks on a completer, so a test
/// can hold saves in flight and release them one at a time.
class _GatedSaveBackend extends FakePyxisBackend {
  final gates = <Completer<void>>[];

  @override
  Future<FfiSettingsView> saveSettings(FfiSettingsInput input) async {
    final gate = Completer<void>();
    gates.add(gate);
    await gate.future;
    return super.saveSettings(input);
  }
}

/// The AppearanceScreen body's vertical ListView — the hex TextField adds a
/// second (horizontal) Scrollable, so scrolls must target this one exactly.
final Finder _verticalScroll = find.byWidgetPredicate(
  (Widget w) => w is Scrollable && w.axisDirection == AxisDirection.down,
);

Widget _appWith(PyxisAppController app, Widget home) {
  return ListenableBuilder(
    listenable: app,
    builder: (_, _) => MaterialApp(
      theme: buildPyxisTheme(
        brightness: Brightness.light,
        lightSurface: app.lightSurface,
        accent: app.accentPreset,
        customAccentHex: app.customAccentHex,
        density: app.uiDensity,
        reducedMotion: app.reducedMotion,
      ),
      darkTheme: buildPyxisTheme(
        brightness: Brightness.dark,
        darkSurface: app.darkSurface,
        accent: app.accentPreset,
        customAccentHex: app.customAccentHex,
        density: app.uiDensity,
        reducedMotion: app.reducedMotion,
      ),
      themeMode: app.flutterThemeMode,
      // Mirrors main.dart's MaterialApp.builder: the single place text
      // scaling is applied (systemScale * textScaleFactor), so widget
      // tests exercise the same path the live app runs.
      builder: (context, child) {
        final systemScale = MediaQuery.textScalerOf(context).scale(1.0);
        return MediaQuery(
          data: MediaQuery.of(context).copyWith(
            textScaler: TextScaler.linear(systemScale * app.textScaleFactor),
          ),
          child: child ?? const SizedBox.shrink(),
        );
      },
      home: home,
    ),
  );
}

void main() {
  testWidgets('appearance settings persist and hydrate on a new controller', (
    tester,
  ) async {
    final backend = FakePyxisBackend();
    final app = PyxisAppController(backend);
    addTearDown(() => backend.shutdown());

    app.setThemeMode(PyxisThemeMode.system);
    app.setDarkSurface(PyxisDarkSurface.graphite);
    app.setLightSurface(PyxisLightSurface.paper);
    app.setAccentPreset(PyxisAccentPreset.rose);
    app.setCustomAccentHex('#00ff00');
    app.setUiDensity(PyxisUiDensity.spacious);
    app.setTextScale(PyxisTextScale.xlarge);
    app.setReducedMotion(true);
    // Setters serialize their saves; drain the whole queue before reading the
    // backend state back (timers never fire in a testWidgets body unless
    // pumped, so Future.delayed would hang here).
    await app.appearanceSavesDone;
    app.dispose();

    final restored = PyxisAppController(backend);
    addTearDown(restored.dispose);

    expect(restored.themeMode, PyxisThemeMode.system);
    expect(restored.darkSurface, PyxisDarkSurface.graphite);
    expect(restored.lightSurface, PyxisLightSurface.paper);
    expect(restored.accentPreset, PyxisAccentPreset.rose);
    expect(restored.customAccentHex, '#00FF00');
    expect(restored.uiDensity, PyxisUiDensity.spacious);
    expect(restored.textScale, PyxisTextScale.xlarge);
    expect(restored.reducedMotion, isTrue);
  });

  testWidgets('rapid taps keep the newest choice even with overlapping saves', (
    tester,
  ) async {
    // A backend whose saves block on a gate, so several saves genuinely
    // overlap — the situation that used to let an older response revert a
    // newer tap.
    final backend = _GatedSaveBackend();
    final app = PyxisAppController(backend);
    addTearDown(() {
      app.dispose();
      return backend.shutdown();
    });

    app.setDarkSurface(PyxisDarkSurface.amoled);
    app.setDarkSurface(PyxisDarkSurface.nord);
    app.setDarkSurface(PyxisDarkSurface.graphite);
    app.setAccentPreset(PyxisAccentPreset.teal);
    app.setAccentPreset(PyxisAccentPreset.coral);
    expect(
      backend.gates,
      hasLength(1),
      reason: 'only the first save is in flight',
    );

    // The serialized queue registers each save's gate only when it reaches
    // it; release them one at a time, with the newest state queued behind.
    const taps = 5;
    for (var i = 0; i < taps; i++) {
      while (backend.gates.length <= i) {
        await Future<void>.value();
      }
      backend.gates[i].complete();
      if (i == 0) {
        // Save A (AMOLED) finished while newer taps are queued. Save B only
        // starts once A's response has been processed — by then the
        // generation gate must have skipped A's stale response, so the
        // surface never flashes back to AMOLED.
        while (backend.gates.length < 2) {
          await Future<void>.value();
        }
        expect(
          app.darkSurface,
          PyxisDarkSurface.graphite,
          reason: 'a superseded response never flashes back',
        );
        expect(
          app.accentPreset,
          PyxisAccentPreset.coral,
          reason: 'a superseded response never flashes back',
        );
      }
    }
    await app.appearanceSavesDone;

    expect(
      app.darkSurface,
      PyxisDarkSurface.graphite,
      reason: 'newest surface wins',
    );
    expect(
      app.accentPreset,
      PyxisAccentPreset.coral,
      reason: 'newest accent wins',
    );
    final stored = backend.getSettings();
    expect(
      stored.darkSurface,
      'graphite',
      reason: 'the last tap reached the file',
    );
    expect(stored.accentPreset, 'coral');
  });

  testWidgets(
    'System mode switches between the chosen dark and light surfaces',
    (tester) async {
      tester.platformDispatcher.platformBrightnessTestValue = Brightness.light;
      addTearDown(tester.platformDispatcher.clearPlatformBrightnessTestValue);

      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() {
        app.dispose();
        return backend.shutdown();
      });
      app.setThemeMode(PyxisThemeMode.system);
      app.setDarkSurface(PyxisDarkSurface.amoled);
      app.setLightSurface(PyxisLightSurface.paper);

      late PyxisPalette palette;
      await tester.pumpWidget(
        _appWith(
          app,
          Builder(
            builder: (context) {
              palette = PyxisPalette.of(context);
              return const SizedBox.shrink();
            },
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(palette.brightness, Brightness.light);
      expect(palette.bg, const Color(0xFFFAF8F5));

      tester.platformDispatcher.platformBrightnessTestValue = Brightness.dark;
      await tester.pumpAndSettle();
      expect(palette.brightness, Brightness.dark);
      expect(palette.bg, const Color(0xFF000000));
    },
  );

  testWidgets(
    'custom hex validates, picks onAccent, and clears to the preset',
    (tester) async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() {
        app.dispose();
        return backend.shutdown();
      });

      expect(app.setCustomAccentHex('red'), isFalse);
      expect(app.customAccentHex, isNull);
      expect(app.setCustomAccentHex('#7c3aed'), isTrue);
      expect(app.customAccentHex, '#7C3AED');

      final accent = PyxisPalette.colorFromHex(app.customAccentHex)!;
      final palette = PyxisPalette.from(customAccentHex: app.customAccentHex);
      expect(palette.accent, accent);
      expect(palette.onAccent, PyxisPalette.bestOnAccent(accent));

      expect(app.setCustomAccentHex(null), isTrue);
      expect(app.customAccentHex, isNull);
      expect(app.accentPreset, PyxisAccentPreset.blue);
    },
  );

  testWidgets(
    'AppearanceScreen changes density, text size, motion, and resets',
    (tester) async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() {
        app.dispose();
        return backend.shutdown();
      });

      await tester.pumpWidget(_appWith(app, AppearanceScreen(app: app)));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('appearance-live-preview')),
        findsOneWidget,
      );

      await tester.scrollUntilVisible(
        find.text('Compact'),
        120,
        scrollable: _verticalScroll,
      );
      await tester.tap(find.text('Compact'));
      await tester.pumpAndSettle();
      expect(app.uiDensity, PyxisUiDensity.compact);

      await tester.scrollUntilVisible(
        find.text('Large (110%)'),
        120,
        scrollable: _verticalScroll,
      );
      await tester.tap(find.text('Large (110%)'));
      await tester.pumpAndSettle();
      expect(app.textScale, PyxisTextScale.large);

      // The preview inherits its scaler from the MaterialApp builder (like
      // main.dart): exactly systemScale * textScaleFactor — never the factor
      // squared. Scroll it back into the lazy ListView's viewport first.
      await tester.scrollUntilVisible(
        find.byKey(const ValueKey('appearance-live-preview')),
        -120,
        scrollable: _verticalScroll,
      );
      final preview = tester.element(
        find.byKey(const ValueKey('appearance-live-preview')),
      );
      expect(
        MediaQuery.textScalerOf(preview).scale(12.0),
        closeTo(12 * 1.10, 0.001),
        reason: 'preview text scales once, not twice',
      );

      await tester.scrollUntilVisible(
        find.text('Reduce motion'),
        120,
        scrollable: _verticalScroll,
      );
      await tester.tap(find.text('Reduce motion'));
      await tester.pumpAndSettle();
      expect(app.reducedMotion, isTrue);

      await tester.scrollUntilVisible(
        find.text('Reset appearance to defaults'),
        120,
        scrollable: _verticalScroll,
      );
      await tester.tap(find.text('Reset appearance to defaults'));
      await tester.pumpAndSettle();
      expect(app.themeMode, PyxisThemeMode.dark);
      expect(app.darkSurface, PyxisDarkSurface.midnight);
      expect(app.lightSurface, PyxisLightSurface.daylight);
      expect(app.accentPreset, PyxisAccentPreset.blue);
      expect(app.customAccentHex, isNull);
      expect(app.uiDensity, PyxisUiDensity.comfortable);
      expect(app.textScale, PyxisTextScale.normal);
      expect(app.reducedMotion, isFalse);
      await tester.scrollUntilVisible(
        find.byKey(const ValueKey('appearance-live-preview')),
        -120,
        scrollable: _verticalScroll,
      );
      final resetPreview = tester.element(
        find.byKey(const ValueKey('appearance-live-preview')),
      );
      expect(
        MediaQuery.textScalerOf(resetPreview).scale(12.0),
        closeTo(12.0, 0.001),
        reason: 'reset restores the normal preview scaler',
      );
    },
  );
}
