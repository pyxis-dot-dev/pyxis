import 'package:flutter/gestures.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/features/viewer/pdf_viewer.dart';
import 'package:pyxis/features/viewer/photo_viewer.dart';
import 'package:pyxis/features/viewer/text_editor_screen.dart';
import 'package:pyxis/media/audio_controller.dart';
import 'package:pyxis/media/video_controller.dart';
import 'package:pyxis/platform/pyxis_os.dart';

import 'fake_backend.dart';

class _CountingExportBackend extends FakePyxisBackend {
  _CountingExportBackend({
    super.initialEntries,
  });

  int exportEntryCalls = 0;
  int fmExportCalls = 0;
  int saveToDeviceCalls = 0;

  @override
  Future<String?> exportEntry(String id) {
    exportEntryCalls++;
    return super.exportEntry(id);
  }

  @override
  Future<FfiExportResult?> fmExport(List<FfiItemRef> items) {
    fmExportCalls++;
    return super.fmExport(items);
  }

  @override
  Future<FfiSaveResult?> saveToDevice(List<FfiItemRef> items) {
    saveToDeviceCalls++;
    return super.saveToDevice(items);
  }
}

void main() {
  tearDown(() {
    debugOverridePyxisOs = null;
  });

  group('F5 / LAW-03.5: pyxisOS removes plaintext export from the UI', () {
    test('PyxisAppController clamps export, saveToDevice, and quickUnlock on pyxisOS', () {
      debugOverridePyxisOs = true;

      final desktopBackend = FakePyxisBackend(platform: 'desktop');
      final desktopApp = PyxisAppController(desktopBackend);
      addTearDown(() async {
        desktopApp.dispose();
        await desktopBackend.shutdown();
      });
      expect(desktopApp.platformInfo.export_, isFalse);
      expect(desktopApp.platformInfo.saveToDevice, isFalse);
      expect(desktopApp.platformInfo.quickUnlock, isFalse);

      final androidBackend = FakePyxisBackend(
        platform: 'android',
        quickUnlockSupported: true,
      );
      final androidApp = PyxisAppController(androidBackend);
      addTearDown(() async {
        androidApp.dispose();
        await androidBackend.shutdown();
      });
      expect(androidApp.platformInfo.export_, isFalse);
      expect(androidApp.platformInfo.saveToDevice, isFalse);
      expect(androidApp.platformInfo.quickUnlock, isFalse);
    });

    test('BrowserController.exportSelected refuses on pyxisOS without calling backend', () async {
      debugOverridePyxisOs = true;
      final entry = FfiEntryInfo(
        id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        name: 'secret.txt',
        size: BigInt.from(128),
        kind: 'text',
        tags: const [],
      );
      final backend = _CountingExportBackend(initialEntries: [entry]);
      final app = PyxisAppController(backend);
      final browser = BrowserController(app);
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      browser.setSelectionKeys({'file:${entry.id}'});

      await browser.exportSelected();

      expect(backend.fmExportCalls, 0);
      expect(backend.saveToDeviceCalls, 0);
      expect(backend.exportEntryCalls, 0);
      expect(app.error?.code, 'not-on-this-device');
    });

    testWidgets('VaultShell selection bar and context menu hide Export on pyxisOS (present on desktop)', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final entry = FfiEntryInfo(
        id: '11111111111111111111111111111111',
        name: 'passport.jpg',
        size: BigInt.from(4096),
        kind: 'image',
        tags: const [],
      );

      // 1. pyxisOS: no Export / Save to device button or context menu item.
      debugOverridePyxisOs = true;
      final osBackend = _CountingExportBackend(initialEntries: [entry]);
      final osApp = PyxisAppController(osBackend);
      final osBrowser = BrowserController(osApp);
      addTearDown(() async {
        osBrowser.dispose();
        osApp.dispose();
        await osBackend.shutdown();
      });
      await osApp.pickExistingVault();
      await osApp.unlockWithPassword('correct-horse-battery');
      osBrowser.setSelectionKeys({'file:${entry.id}'});

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: VaultShell(app: osApp, browser: osBrowser),
        ),
      );
      await tester.pumpAndSettle();

      // Selection bar is visible (Delete is there), but Export / Save to device are absent.
      expect(find.text('Delete'), findsOneWidget);
      expect(find.text('Export'), findsNothing);
      expect(find.text('Save to device'), findsNothing);

      // Open right-click context menu on the item.
      final tile = find.text('passport.jpg').first;
      await tester.tap(tile, buttons: kSecondaryMouseButton);
      await tester.pumpAndSettle();

      expect(find.text('Rename…'), findsOneWidget);
      expect(find.text('Export…'), findsNothing);
      expect(find.text('Save to device…'), findsNothing);

      // Dismiss context menu.
      await tester.tapAt(const Offset(5, 5));
      await tester.pumpAndSettle();

      // 2. Desktop control: Export is shown in selection bar and context menu.
      debugOverridePyxisOs = null;
      final desktopBackend = _CountingExportBackend(initialEntries: [entry]);
      final desktopApp = PyxisAppController(desktopBackend);
      final desktopBrowser = BrowserController(desktopApp);
      addTearDown(() async {
        desktopBrowser.dispose();
        desktopApp.dispose();
        await desktopBackend.shutdown();
      });
      await desktopApp.pickExistingVault();
      await desktopApp.unlockWithPassword('correct-horse-battery');
      desktopBrowser.setSelectionKeys({'file:${entry.id}'});

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: VaultShell(app: desktopApp, browser: desktopBrowser),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Export'), findsOneWidget);

      final desktopTile = find.text('passport.jpg').first;
      await tester.tap(desktopTile, buttons: kSecondaryMouseButton);
      await tester.pumpAndSettle();

      expect(find.text('Export…'), findsOneWidget);
    });

    testWidgets('PhotoViewer, PdfViewer, and TextEditor hide Export actions on pyxisOS even if callback supplied', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      debugOverridePyxisOs = true;
      final img = FfiEntryInfo(
        id: '22222222222222222222222222222222',
        name: 'photo.jpg',
        size: BigInt.from(2048),
        kind: 'image',
        tags: const [],
      );
      final pdf = FfiEntryInfo(
        id: '33333333333333333333333333333333',
        name: 'doc.pdf',
        size: BigInt.from(4096),
        kind: 'pdf',
        tags: const [],
      );
      final txt = FfiEntryInfo(
        id: '44444444444444444444444444444444',
        name: 'note.md',
        size: BigInt.from(16),
        kind: 'text',
        tags: const [],
      );
      final backend = FakePyxisBackend(initialEntries: [img, pdf, txt]);
      backend.fakeTextFiles[txt.id] = 'hello';
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');

      // PhotoViewerScreen
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: PhotoViewerScreen(
            app: app,
            images: [img],
            initialIndex: 0,
            onExportEntry: (_) async {},
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byTooltip('Export'), findsNothing);

      // PdfViewerScreen
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: PdfViewerScreen(
            app: app,
            entry: pdf,
            onExportEntry: (_) async {},
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byTooltip('Export PDF'), findsNothing);

      // TextEditorScreen
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: TextEditorScreen(
            app: app,
            entry: txt,
            initialContent: 'hello',
            onExportEntry: (_) async {},
          ),
        ),
      );
      await tester.pumpAndSettle();
      // Open the overflow menu and verify "Export copy…" is absent.
      await tester.tap(find.byTooltip('Editor options'));
      await tester.pumpAndSettle();
      expect(find.text('Export copy…'), findsNothing);
    });
  });

  group('F5 / LAW-05.4: pyxisOS forbids loopback HTTP media fallback', () {
    test('PyxisVideoController fails closed without touching loopback on pyxisOS', () async {
      debugOverridePyxisOs = true;
      var loopbackCalled = false;

      // In-memory pyxis:// stream works and never touches loopback.
      final inMem = await PyxisVideoController.resolvePlaybackUri(
        entryId: 'abcd',
        streamProtocolAttached: true,
        fetchLoopbackBase: () async {
          loopbackCalled = true;
          return 'http://127.0.0.1:9999/v/tok';
        },
      );
      expect(inMem, 'pyxis://abcd');
      expect(loopbackCalled, isFalse);

      // When pyxis:// stream is unavailable on pyxisOS: returns null and never
      // invokes fetchLoopbackBase.
      final failed = await PyxisVideoController.resolvePlaybackUri(
        entryId: 'abcd',
        streamProtocolAttached: false,
        fetchLoopbackBase: () async {
          loopbackCalled = true;
          return 'http://127.0.0.1:9999/v/tok';
        },
      );
      expect(failed, isNull);
      expect(loopbackCalled, isFalse);

      expect(
        () => PyxisVideoController.buildFallbackVideoUri(
          'http://127.0.0.1:9999/v/tok',
          'abcd',
        ),
        throwsStateError,
      );

      // Desktop still falls back cleanly when pyxis:// is not attached.
      debugOverridePyxisOs = null;
      final fallback = await PyxisVideoController.resolvePlaybackUri(
        entryId: 'abcd',
        streamProtocolAttached: false,
        fetchLoopbackBase: () async {
          loopbackCalled = true;
          return 'http://127.0.0.1:9999/v/tok';
        },
      );
      expect(loopbackCalled, isTrue);
      expect(fallback, 'http://127.0.0.1:9999/v/tok/video/abcd');
    });

    test('PyxisAudioController fails closed without touching loopback on pyxisOS', () async {
      debugOverridePyxisOs = true;
      var loopbackCalled = false;

      final inMem = await PyxisAudioController.resolvePlaybackUri(
        entryId: 'ef01',
        streamProtocolAttached: true,
        fetchLoopbackBase: () async {
          loopbackCalled = true;
          return 'http://127.0.0.1:9999/v/tok';
        },
      );
      expect(inMem, 'pyxis://ef01');
      expect(loopbackCalled, isFalse);

      final failed = await PyxisAudioController.resolvePlaybackUri(
        entryId: 'ef01',
        streamProtocolAttached: false,
        fetchLoopbackBase: () async {
          loopbackCalled = true;
          return 'http://127.0.0.1:9999/v/tok';
        },
      );
      expect(failed, isNull);
      expect(loopbackCalled, isFalse);

      // Desktop still falls back cleanly.
      debugOverridePyxisOs = null;
      final fallback = await PyxisAudioController.resolvePlaybackUri(
        entryId: 'ef01',
        streamProtocolAttached: false,
        fetchLoopbackBase: () async {
          loopbackCalled = true;
          return 'http://127.0.0.1:9999/v/tok';
        },
      );
      expect(loopbackCalled, isTrue);
      expect(fallback, 'http://127.0.0.1:9999/v/tok/video/ef01');
    });
  });
}
