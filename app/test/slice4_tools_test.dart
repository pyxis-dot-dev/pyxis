import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/container/container_screen.dart';
import 'package:pyxis/features/diagnostics/diagnostics_screen.dart';
import 'package:pyxis/features/player/video_player_screen.dart';
import 'package:pyxis/features/settings/settings_screen.dart';
import 'package:pyxis/main.dart';

import 'fake_backend.dart';

void main() {
  group('Slice 4 widget tests (Video, Container, Settings, Diagnostics)', () {
    testWidgets(
      'VideoPlayerScreen renders controls, toggles fullscreen, swipes between videos, and pops on lock',
      (tester) async {
        final videos = [
          FfiEntryInfo(
            id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            name: 'vacation.mp4',
            size: BigInt.from(12 * 1024 * 1024),
            kind: 'video',
            tags: const [],
          ),
          FfiEntryInfo(
            id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
            name: 'sunset_clip.mp4',
            size: BigInt.from(8 * 1024 * 1024),
            kind: 'video',
            tags: const [],
          ),
        ];
        final backend = FakePyxisBackend(initialEntries: videos);
        final app = PyxisAppController(backend);
        await app.pickExistingVault();
        await app.unlockWithPassword('correct-horse-battery');
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: Builder(
              builder: (ctx) => Scaffold(
                body: Center(
                  child: ElevatedButton(
                    onPressed: () {
                      Navigator.of(ctx).push(
                        MaterialPageRoute<void>(
                          builder: (_) => VideoPlayerScreen(
                            app: app,
                            entry: videos.first,
                            videos: videos,
                            initialIndex: 0,
                          ),
                        ),
                      );
                    },
                    child: const Text('OPEN_VIDEO'),
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.pump();
        await tester.tap(find.text('OPEN_VIDEO'));
        await tester.pumpAndSettle();

        expect(find.text('vacation.mp4'), findsWidgets);
        expect(find.textContaining('1 / 2'), findsOneWidget);
        expect(find.byTooltip('Play (K)'), findsWidgets);
        expect(find.byTooltip('Fullscreen (F)'), findsWidgets);

        // Toggle fullscreen on and back off via button.
        await tester.tap(find.byTooltip('Fullscreen (F)').first);
        await tester.pumpAndSettle();
        expect(find.byTooltip('Exit fullscreen (F)'), findsWidgets);

        await tester.tap(find.byTooltip('Exit fullscreen (F)').first);
        await tester.pumpAndSettle();
        expect(find.byTooltip('Fullscreen (F)'), findsWidgets);

        // Swipe left to advance to the second video.
        // Start beside the centre play button, which sits over the page.
        await tester.dragFrom(const Offset(620, 300), const Offset(-500, 0));
        await tester.pumpAndSettle();
        expect(find.text('sunset_clip.mp4'), findsWidgets);
        expect(find.textContaining('2 / 2'), findsOneWidget);

        // Tap Previous video chevron to return to the first video.
        await tester.tap(find.byTooltip('Previous video (P)'));
        await tester.pumpAndSettle();
        expect(find.text('vacation.mp4'), findsWidgets);
        expect(find.textContaining('1 / 2'), findsOneWidget);

        // Vault lock dismisses VideoPlayerScreen cleanly.
        await app.lockVault();
        await tester.pumpAndSettle();
        expect(find.text('OPEN_VIDEO'), findsOneWidget);
      },
    );

    testWidgets('ContainerScreen displays details, grows container, and runs integrity check', (
      tester,
    ) async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ContainerScreen(app: app),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('XChaCha20-Poly1305'), findsOneWidget);

      // Grow container via the Grow button.
      final growBtn = find.textContaining('Grow to ');
      await tester.ensureVisible(growBtn);
      await tester.tap(growBtn);
      await tester.pumpAndSettle();
      expect(backend.growCalls, 1);

      await tester.scrollUntilVisible(
        find.text('Run integrity check'),
        200,
        scrollable: find
            .descendant(
              of: find.byType(ListView),
              matching: find.byType(Scrollable),
            )
            .first,
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Run integrity check'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('Healthy (all authentic)'));
      expect(find.text('Healthy (all authentic)'), findsOneWidget);
    });

    testWidgets('Recover into a new vault hides the progress bar when done', (
      tester,
    ) async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ContainerScreen(app: app),
        ),
      );
      await tester.pumpAndSettle();

      final btn = find.text('Choose destination & recover…');
      await tester.scrollUntilVisible(
        btn,
        200,
        scrollable: find
            .descendant(
              of: find.byType(ListView),
              matching: find.byType(Scrollable),
            )
            .first,
      );
      await tester.enterText(
        find.widgetWithText(TextField, 'Password for the new recovered vault'),
        'recovered-pass-123',
      );
      await tester.ensureVisible(btn);
      await tester.tap(btn);
      await tester.pumpAndSettle();

      expect(find.text('/tmp/recovered'), findsOneWidget);
      expect(app.progress, isNull);
    });

    testWidgets('Android recovery asks where to keep the new vault', (
      tester,
    ) async {
      final backend = FakePyxisBackend(platform: 'android');
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ContainerScreen(app: app),
        ),
      );
      await tester.pumpAndSettle();

      final btn = find.text('Recover into new vault');
      await tester.scrollUntilVisible(
        btn,
        200,
        scrollable: find
            .descendant(
              of: find.byType(ListView),
              matching: find.byType(Scrollable),
            )
            .first,
      );
      final place = find.byKey(const Key('recover-place'));
      await tester.ensureVisible(place);
      expect(find.text('Documents/Pyxis (default)'), findsOneWidget);
      // Pick "Inside Pyxis (app storage)" (the menu overlay is not
      // reliably hit-testable inside the scrolled ListView in tests).
      final dropdown = tester.widget<DropdownButton<String>>(
        find.descendant(
          of: place,
          matching: find.byType(DropdownButton<String>),
        ),
      );
      expect(dropdown.items!.map((i) => i.value), ['default', 'pick', 'app']);
      dropdown.onChanged!('app');
      await tester.pumpAndSettle();
      expect(find.text('Inside Pyxis (app storage)'), findsOneWidget);

      await tester.enterText(
        find.widgetWithText(TextField, 'New recovered vault name'),
        'Rescued',
      );
      await tester.enterText(
        find.widgetWithText(TextField, 'Password for the new recovered vault'),
        'recovered-pass-123',
      );
      await tester.ensureVisible(btn);
      await tester.tap(btn);
      await tester.pumpAndSettle();

      expect(backend.lastRecoverPlace, 'app');
      expect(find.text('/data/vaults/Rescued'), findsOneWidget);
      expect(app.progress, isNull);
    });

    testWidgets('An empty 0/0 progress update hides the progress bar', (
      tester,
    ) async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });
      backend.events.add(
        PyxisEvent.progress(
          label: 'Extracting… 1/2',
          done: BigInt.one,
          total: BigInt.two,
          cancellable: true,
          bytes: false,
        ),
      );
      await tester.pump();
      expect(app.progress, isNotNull);
      backend.events.add(
        PyxisEvent.progress(
          label: '',
          done: BigInt.zero,
          total: BigInt.zero,
          cancellable: true,
          bytes: true,
        ),
      );
      await tester.pump();
      expect(app.progress, isNull);
    });

    testWidgets('SettingsScreen saves settings and renders Android QuickUnlock section', (
      tester,
    ) async {
      final backend = FakePyxisBackend(
        platform: 'android',
        quickUnlockSupported: true,
      );
      final app = PyxisAppController(backend);
      await app.mobileChooseVault(name: 'Photos', create: false);
      await app.unlockWithPassword('correct-horse-battery');
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: SettingsScreen(app: app),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Auto-lock & Privacy'), findsOneWidget);
      expect(find.text('Always enabled on Android.'), findsOneWidget);

      // Toggle a setting and verify saveSettings() is called.
      await tester.tap(find.text('Keep unlocked during video / slideshow playback'));
      await tester.pumpAndSettle();
      expect(backend.saveSettingsCalls, 1);
      expect(app.settings.playbackKeepsUnlocked, isFalse);

      await tester.scrollUntilVisible(find.text('Quick unlock with biometrics'), 200);
      expect(find.text('Quick unlock with biometrics'), findsOneWidget);
      expect(find.text('Turn on quick unlock'), findsOneWidget);
    });

    testWidgets('DiagnosticsScreen polls diagPing and displays lag + lifecycle log', (
      tester,
    ) async {
      final backend = FakePyxisBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: DiagnosticsScreen(app: app),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('12ms'), findsOneWidget);
      expect(find.text('app resumed'), findsOneWidget);
    });

    testWidgets('End-to-end PyxisApp Start -> Unlock -> Vault -> Lock dismisses overlays and resets state', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final backend = FakePyxisBackend(
        lastVault: const FfiLastVault(path: '/home/user/Vault', name: 'Vault'),
        initialEntries: [
          FfiEntryInfo(
            id: '11111111111111111111111111111111',
            name: 'photo.jpg',
            size: BigInt.from(2048),
            kind: 'image',
            tags: const [],
          ),
        ],
      );

      await tester.pumpWidget(PyxisApp(backend: backend));
      await tester.pumpAndSettle();

      // Start -> Unlock
      await tester.tap(find.text('Unlock Vault'));
      await tester.pumpAndSettle();

      // Unlock -> Vault
      await tester.enterText(find.byType(TextField), 'correct-horse-battery');
      await tester.tap(find.widgetWithText(FilledButton, 'Unlock'));
      await tester.pumpAndSettle();
      expect(find.text('photo.jpg'), findsOneWidget);

      // Push Settings overlay, then trigger background lock -> overlay is popped
      // and app returns cleanly to StartScreen.
      await tester.tap(find.byTooltip('Settings'));
      await tester.pumpAndSettle();
      expect(find.text('Settings & Security'), findsOneWidget);

      backend.events.add(const PyxisEvent.lockedInBackground());
      await tester.pumpAndSettle();
      expect(find.text('Settings & Security'), findsNothing);
      expect(find.text('Unlock Vault'), findsOneWidget);
    });
  });
}
