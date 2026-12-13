import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/auth_screens.dart';
import 'package:pyxis/features/auth/pyxis_os_recover_screen.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/platform/pyxis_os.dart';
import 'package:pyxis/platform/pyxis_os_import.dart';
import 'package:pyxis/platform/pyxis_os_sticks.dart';

import 'fake_backend.dart';

const _degradedWarning =
    "This container's two superblock copies do not both check out. "
    'The vault is open read-only. Check which files are still authentic, '
    'or recover them into a new container.';

const _bannerText =
    'This vault stopped in the middle of saving and is read-only. '
    'Your files are safe to read.';

/// Captures exact passwords and arguments passed to [recoverContainerIntoDir].
class _RecordingRecoverBackend extends FakePyxisBackend {
  _RecordingRecoverBackend({super.initialEntries});

  String? lastSourcePassword;
  String? lastDestPassword;

  @override
  Future<FfiSalvageView> recoverContainerIntoDir({
    required String source,
    required String dest,
    required String sourcePassword,
    required String destPassword,
    required bool includePartial,
  }) {
    lastSourcePassword = sourcePassword;
    lastDestPassword = destPassword;
    return super.recoverContainerIntoDir(
      source: source,
      dest: dest,
      sourcePassword: sourcePassword,
      destPassword: destPassword,
      includePartial: includePartial,
    );
  }
}

void main() {
  tearDown(() {
    debugOverridePyxisOs = null;
  });

  const fatVault = PyxisOsVault(
    device: '/dev/sda1',
    uuid: 'AAAA-1111',
    directory: 'Photos',
    filesystem: 'vfat',
  );

  const ext4Vault = PyxisOsVault(
    device: '/dev/sdb1',
    uuid: 'BBBB-2222',
    directory: 'Archive',
    filesystem: 'ext4',
  );

  final sampleEntry = FfiEntryInfo(
    id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    name: 'family.jpg',
    size: BigInt.from(4096),
    kind: 'image',
    tags: const [],
  );

  void setDesktopViewport(WidgetTester tester) {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });
  }

  group('F8 suggestRecoveredVaultName', () {
    test('suggests "<old> recovered" when free and avoids existing names case-insensitively', () {
      expect(
        suggestRecoveredVaultName('Photos', const ['Photos']),
        'Photos recovered',
      );
      expect(
        suggestRecoveredVaultName(
          'Photos',
          const ['Photos', 'Photos recovered'],
        ),
        'Photos recovered 2',
      );
      expect(
        suggestRecoveredVaultName(
          'Photos',
          const ['photos', 'PHOTOS RECOVERED', 'photos recovered 2'],
        ),
        'Photos recovered 3',
      );
    });

    test('keeps suggested names within 255 UTF-8 bytes and valid', () {
      final longName = 'a' * 250;
      final suggested = suggestRecoveredVaultName(longName, [longName]);
      expect(utf8.encode(suggested).length, lessThanOrEqualTo(255));
      expect(isValidVaultDirectoryName(suggested), isTrue);
      expect(suggested.endsWith(' recovered'), isTrue);

      final unicodeLong = '日' * 90;
      final suggestedUnicode = suggestRecoveredVaultName(
        unicodeLong,
        [unicodeLong],
      );
      expect(utf8.encode(suggestedUnicode).length, lessThanOrEqualTo(255));
      expect(isValidVaultDirectoryName(suggestedUnicode), isTrue);
    });
  });

  group('F8 VaultShell degraded banner recover button visibility', () {
    testWidgets(
      'appears only on pyxisOS for a degraded vault on a stick',
      (tester) async {
        setDesktopViewport(tester);

        // 1. Not on pyxisOS, degraded vault -> no button.
        debugOverridePyxisOs = false;
        final desktopBackend = FakePyxisBackend(initialEntries: [sampleEntry])
          ..readOnly = true
          ..vaultWarning = _degradedWarning;
        final desktopApp = PyxisAppController(desktopBackend);
        final desktopBrowser = BrowserController(desktopApp);
        addTearDown(() async {
          desktopBrowser.dispose();
          desktopApp.dispose();
          await desktopBackend.shutdown();
        });
        await desktopApp.pickExistingVault();
        expect(
          await desktopApp.unlockWithPassword('correct-horse-battery'),
          isTrue,
        );
        desktopApp.osVault = fatVault;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: VaultShell(app: desktopApp, browser: desktopBrowser),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text(_bannerText), findsOneWidget);
        expect(find.text('Recover this vault…'), findsNothing);

        // 2. On pyxisOS, degraded vault NOT on a stick (osVault == null) -> no button.
        debugOverridePyxisOs = true;
        final noStickBackend = FakePyxisBackend(initialEntries: [sampleEntry])
          ..readOnly = true
          ..vaultWarning = _degradedWarning;
        final noStickApp = PyxisAppController(noStickBackend);
        final noStickBrowser = BrowserController(noStickApp);
        addTearDown(() async {
          noStickBrowser.dispose();
          noStickApp.dispose();
          await noStickBackend.shutdown();
        });
        await noStickApp.pickExistingVault();
        expect(
          await noStickApp.unlockWithPassword('correct-horse-battery'),
          isTrue,
        );
        noStickApp.osVault = null;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: VaultShell(app: noStickApp, browser: noStickBrowser),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text(_bannerText), findsOneWidget);
        expect(find.text('Recover this vault…'), findsNothing);

        // 3. On pyxisOS, healthy vault on a stick -> no banner and no button.
        final healthyBackend = FakePyxisBackend(initialEntries: [sampleEntry]);
        final healthyApp = PyxisAppController(healthyBackend);
        final healthyBrowser = BrowserController(healthyApp);
        addTearDown(() async {
          healthyBrowser.dispose();
          healthyApp.dispose();
          await healthyBackend.shutdown();
        });
        await healthyApp.pickExistingVault();
        expect(
          await healthyApp.unlockWithPassword('correct-horse-battery'),
          isTrue,
        );
        healthyApp.osVault = fatVault;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: VaultShell(app: healthyApp, browser: healthyBrowser),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('degraded-vault-banner')), findsNothing);
        expect(find.text('Recover this vault…'), findsNothing);

        // 4. On pyxisOS, degraded vault on a stick -> button appears and opens screen on Enter.
        final osBackend = FakePyxisBackend(initialEntries: [sampleEntry])
          ..readOnly = true
          ..vaultWarning = _degradedWarning;
        final osApp = PyxisAppController(osBackend);
        final osBrowser = BrowserController(osApp);
        addTearDown(() async {
          osBrowser.dispose();
          osApp.dispose();
          await osBackend.shutdown();
        });
        await osApp.pickExistingVault();
        expect(
          await osApp.unlockWithPassword('correct-horse-battery'),
          isTrue,
        );
        osApp.osVault = fatVault;
        osApp.osExposedUuid = fatVault.uuid;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: VaultShell(app: osApp, browser: osBrowser),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text(_bannerText), findsOneWidget);
        expect(find.text('Recover this vault…'), findsOneWidget);

        // Pressing Enter activates the autofocused "Recover this vault…" button.
        await tester.sendKeyEvent(LogicalKeyboardKey.enter);
        await tester.pumpAndSettle();

        expect(find.byType(PyxisOsRecoverScreen), findsOneWidget);
      },
    );
  });

  group('F8 PyxisOsRecoverScreen Option A flow', () {
    testWidgets(
      'prefilled name avoids existing folders on the volume and folder field is focused',
      (tester) async {
        setDesktopViewport(tester);
        debugOverridePyxisOs = true;

        final backend = _RecordingRecoverBackend(initialEntries: [sampleEntry])
          ..readOnly = true
          ..vaultWarning = _degradedWarning;
        final app = PyxisAppController(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await app.pickExistingVault();
        expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
        app.osVault = fatVault;
        app.osExposedUuid = fatVault.uuid;

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: PyxisOsRecoverScreen(
              controller: app,
              source: fatVault,
              listVolumeFolders: (_) async => const [
                'Photos',
                'Photos recovered',
              ],
            ),
          ),
        );
        await tester.pumpAndSettle();

        final folderField = tester.widget<TextField>(
          find.byKey(const Key('recover-folder-field')),
        );
        expect(folderField.controller?.text, 'Photos recovered 2');
        expect(
          isValidVaultDirectoryName(folderField.controller!.text),
          isTrue,
        );
        expect(folderField.focusNode?.hasFocus, isTrue);

        expect(
          find.text(
            'Your files are copied into a new folder on this stick. '
            'The damaged folder is left as it is. '
            'You need free space for a second copy.',
          ),
          findsOneWidget,
        );

        final checkbox = tester.widget<CheckboxListTile>(
          find.byKey(const Key('recover-include-partial')),
        );
        expect(checkbox.value, isFalse);
      },
    );

    testWidgets(
      'keyboard flow: Tab to password, type password, Enter calls recoverOsVault with right args and shows summary',
      (tester) async {
        setDesktopViewport(tester);
        debugOverridePyxisOs = true;

        final backend = _RecordingRecoverBackend(initialEntries: [sampleEntry])
          ..readOnly = true
          ..vaultWarning = _degradedWarning;
        backend.onRecoverContainerIntoDir = ({
          required String source,
          required String dest,
          required bool includePartial,
        }) async {
          return FfiSalvageView(
            dest: dest,
            usedOlderGeneration: true,
            generation: BigInt.from(7),
            recovered: [
              FfiHealthyView(
                name: 'family.jpg',
                kind: 'file',
                size: BigInt.from(4096),
                thumbnailOk: true,
              ),
              FfiHealthyView(
                name: 'notes.md',
                kind: 'file',
                size: BigInt.from(512),
                thumbnailOk: false,
              ),
            ],
            partialRecovered: [
              FfiPartialView(
                name: 'clip.mp4',
                originalSize: BigInt.from(262144),
                authenticBytes: BigInt.from(196608),
                authenticPages: 3,
                totalPages: 4,
                reason: 'last page damaged',
              ),
            ],
            lost: const [
              FfiIssueView(name: 'broken.png', reason: 'damaged page'),
            ],
            partialSkipped: const [],
          );
        };

        final app = PyxisAppController(backend);
        final browser = BrowserController(app);
        addTearDown(() async {
          browser.dispose();
          app.dispose();
          await backend.shutdown();
        });

        await app.pickExistingVault();
        expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
        app.osVault = fatVault;
        app.osExposedUuid = fatVault.uuid;

        final sysdCalls = <Map<String, Object?>>[];
        Future<Map<String, dynamic>> fakeSysd(
          Map<String, Object?> req, {
          Duration timeout = const Duration(seconds: 5),
        }) async {
          sysdCalls.add(Map<String, Object?>.from(req));
          final op = req['op'] as String;
          if (op == 'vault_expose') {
            return {
              'result': 'vault_exposed',
              'device': req['device'],
              'uuid': fatVault.uuid,
              'directory': req['directory'],
              'mount_point': '/run/pyxis/vaults/${fatVault.uuid}',
            };
          }
          return {'result': 'ok'};
        }

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: ListenableBuilder(
              listenable: app,
              builder: (context, _) => VaultShell(
                app: app,
                browser: browser,
                onRecoverOsVault: () => unawaited(
                  openPyxisOsRecoverScreen(
                    context,
                    controller: app,
                    source: fatVault,
                    existingFolders: const ['Photos'],
                    sysd: fakeSysd,
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Enter on focused degraded banner button opens the recover screen.
        await tester.sendKeyEvent(LogicalKeyboardKey.enter);
        await tester.pumpAndSettle();
        expect(find.byType(PyxisOsRecoverScreen), findsOneWidget);

        // Folder field has focus and prefilled free name.
        final folderField = tester.widget<TextField>(
          find.byKey(const Key('recover-folder-field')),
        );
        final passwordField = tester.widget<TextField>(
          find.byKey(const Key('recover-password-field')),
        );
        expect(folderField.controller?.text, 'Photos recovered');
        expect(folderField.focusNode?.hasFocus, isTrue);
        expect(passwordField.focusNode?.hasFocus, isFalse);

        // Single Tab moves focus directly to the password field.
        await tester.sendKeyEvent(LogicalKeyboardKey.tab);
        await tester.pump();
        expect(passwordField.focusNode?.hasFocus, isTrue);

        // Type password into the currently focused field and press Enter.
        tester.testTextInput.enterText('correct-horse-battery');
        await tester.pump();
        await tester.testTextInput.receiveAction(TextInputAction.done);
        await tester.pumpAndSettle();

        // Verify sysd calls and backend arguments.
        expect(
          sysdCalls.map((c) => c['op']).toList(),
          ['vault_release', 'vault_expose'],
        );
        expect(sysdCalls[0]['uuid'], fatVault.uuid);
        expect(sysdCalls[1]['device'], fatVault.device);
        expect(sysdCalls[1]['directory'], 'Photos recovered');
        expect(sysdCalls[1]['create'], isTrue);

        expect(backend.recoverIntoDirCalls, 1);
        expect(backend.lastRecoverSource, '/run/pyxis/mounts/AAAA-1111/Photos');
        expect(backend.lastRecoverDest, '/run/pyxis/vaults/AAAA-1111');
        expect(backend.lastSourcePassword, 'correct-horse-battery');
        expect(backend.lastDestPassword, 'correct-horse-battery');
        expect(backend.lastRecoverIncludePartial, isFalse);

        // Summary built from FfiSalvageView is shown with the exact required notice.
        expect(find.byKey(const Key('recover-summary-view')), findsOneWidget);
        expect(find.text('Recovered'), findsOneWidget);
        expect(find.text('2 files'), findsOneWidget);
        expect(find.text('Partly recovered'), findsOneWidget);
        expect(find.text('Lost'), findsOneWidget);
        expect(find.text('1 file'), findsNWidgets(2));
        expect(find.text(kRecoverNotCopiedNotice), findsOneWidget);

        // Enter closes the summary and reveals the open recovered vault.
        await tester.sendKeyEvent(LogicalKeyboardKey.enter);
        await tester.pumpAndSettle();

        expect(find.byType(PyxisOsRecoverScreen), findsNothing);
        expect(find.byType(VaultShell), findsOneWidget);
        expect(find.byKey(const Key('degraded-vault-banner')), findsNothing);
        expect(app.screen, AppScreen.vault);
        expect(app.osVault?.directory, 'Photos recovered');
        expect(app.vaultInfo?.readOnly, isFalse);
      },
    );

    testWidgets(
      'shows progress with cancel and blocks other input while recovery runs',
      (tester) async {
        setDesktopViewport(tester);
        debugOverridePyxisOs = true;

        final completer = Completer<FfiSalvageView>();
        final backend = _RecordingRecoverBackend(initialEntries: [sampleEntry])
          ..readOnly = true
          ..vaultWarning = _degradedWarning;
        backend.onRecoverContainerIntoDir = ({
          required String source,
          required String dest,
          required bool includePartial,
        }) => completer.future;

        final app = PyxisAppController(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await app.pickExistingVault();
        expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
        app.osVault = fatVault;
        app.osExposedUuid = fatVault.uuid;

        Future<Map<String, dynamic>> fakeSysd(
          Map<String, Object?> req, {
          Duration timeout = const Duration(seconds: 5),
        }) async {
          if (req['op'] == 'vault_expose') {
            return {
              'result': 'vault_exposed',
              'device': req['device'],
              'uuid': fatVault.uuid,
              'directory': req['directory'],
              'mount_point': '/run/pyxis/vaults/${fatVault.uuid}',
            };
          }
          return {'result': 'ok'};
        }

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: PyxisOsRecoverScreen(
              controller: app,
              source: fatVault,
              existingFolders: const ['Photos'],
              sysd: fakeSysd,
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Check includePartial checkbox and submit.
        await tester.tap(find.byKey(const Key('recover-include-partial')));
        await tester.pump();
        await tester.enterText(
          find.byKey(const Key('recover-password-field')),
          'correct-horse-battery',
        );
        await tester.tap(find.byKey(const Key('recover-submit-button')));
        await tester.pump();
        await tester.pump();

        // Progress panel and cancel button are shown; form inputs are disabled.
        expect(find.byKey(const Key('recover-progress-panel')), findsOneWidget);
        expect(find.text('Recovering vault…'), findsOneWidget);
        expect(
          tester
              .widget<TextField>(find.byKey(const Key('recover-folder-field')))
              .enabled,
          isFalse,
        );
        expect(
          tester
              .widget<TextField>(
                find.byKey(const Key('recover-password-field')),
              )
              .enabled,
          isFalse,
        );
        expect(
          tester
              .widget<FilledButton>(
                find.byKey(const Key('recover-submit-button')),
              )
              .onPressed,
          isNull,
        );

        // Escape does not dismiss while busy.
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pump();
        expect(find.byType(PyxisOsRecoverScreen), findsOneWidget);

        // Cancel button triggers the app's existing cancelOperation hook.
        await tester.tap(find.byKey(const Key('recover-cancel-op-button')));
        await tester.pump();
        expect(backend.cancelCalls, 1);
        expect(backend.lastRecoverIncludePartial, isTrue);

        // Complete the pending future cleanly.
        completer.completeError(
          const FfiError(
            code: 'cancelled',
            message: 'Recovery was cancelled.',
            hint: '',
            detail: '',
          ),
        );
        await tester.pumpAndSettle();
        expect(find.text('Recovery was cancelled.'), findsOneWidget);
      },
    );

    testWidgets(
      'non-writable volume (ext4) explains FAT32/exFAT requirement and disables recovery',
      (tester) async {
        setDesktopViewport(tester);
        debugOverridePyxisOs = true;

        final backend = _RecordingRecoverBackend(initialEntries: [sampleEntry])
          ..readOnly = true
          ..vaultWarning = _degradedWarning;
        final app = PyxisAppController(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        await app.pickExistingVault();
        expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
        app.osVault = ext4Vault;

        var sysdCalled = false;
        Future<Map<String, dynamic>> fakeSysd(
          Map<String, Object?> req, {
          Duration timeout = const Duration(seconds: 5),
        }) async {
          sysdCalled = true;
          return {'result': 'ok'};
        }

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: PyxisOsRecoverScreen(
              controller: app,
              source: ext4Vault,
              existingFolders: const ['Archive'],
              sysd: fakeSysd,
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('recover-readonly-warning')),
          findsOneWidget,
        );
        expect(
          find.textContaining('FAT32/exFAT'),
          findsOneWidget,
        );

        final submit = tester.widget<FilledButton>(
          find.byKey(const Key('recover-submit-button')),
        );
        expect(submit.onPressed, isNull);
        expect(
          tester
              .widget<TextField>(find.byKey(const Key('recover-folder-field')))
              .enabled,
          isFalse,
        );
        expect(
          tester
              .widget<TextField>(
                find.byKey(const Key('recover-password-field')),
              )
              .enabled,
          isFalse,
        );
        expect(sysdCalled, isFalse);
      },
    );

    testWidgets(
      'error shows plain message and leaves user on start screen when controller locks session',
      (tester) async {
        setDesktopViewport(tester);
        debugOverridePyxisOs = true;

        final backend = _RecordingRecoverBackend(initialEntries: [sampleEntry])
          ..readOnly = true
          ..vaultWarning = _degradedWarning
          ..recoverIntoDirError = const FfiError(
            code: 'disk-full',
            message: 'Not enough free space on this stick.',
            hint: '',
            detail: '',
          );
        final app = PyxisAppController(backend);
        final browser = BrowserController(app);
        addTearDown(() async {
          browser.dispose();
          app.dispose();
          await backend.shutdown();
        });

        await app.pickExistingVault();
        expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
        app.osVault = fatVault;
        app.osExposedUuid = fatVault.uuid;

        Future<Map<String, dynamic>> fakeSysd(
          Map<String, Object?> req, {
          Duration timeout = const Duration(seconds: 5),
        }) async {
          if (req['op'] == 'vault_expose') {
            return {
              'result': 'vault_exposed',
              'device': req['device'],
              'uuid': fatVault.uuid,
              'directory': req['directory'],
              'mount_point': '/run/pyxis/vaults/${fatVault.uuid}',
            };
          }
          return {'result': 'ok'};
        }

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: ListenableBuilder(
              listenable: app,
              builder: (context, _) => switch (app.screen) {
                AppScreen.start => StartScreen(controller: app),
                _ => VaultShell(
                  app: app,
                  browser: browser,
                  onRecoverOsVault: () => unawaited(
                    openPyxisOsRecoverScreen(
                      context,
                      controller: app,
                      source: fatVault,
                      existingFolders: const ['Photos'],
                      sysd: fakeSysd,
                    ),
                  ),
                ),
              },
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.text('Recover this vault…'));
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('recover-password-field')),
          'correct-horse-battery',
        );
        await tester.testTextInput.receiveAction(TextInputAction.done);
        await tester.pumpAndSettle();

        // Controller locked the session -> popped back to StartScreen with plain error shown.
        expect(app.screen, AppScreen.start);
        expect(find.byType(StartScreen), findsOneWidget);
        expect(find.byType(PyxisOsRecoverScreen), findsNothing);
        expect(
          find.text('Not enough free space on this stick.'),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'Escape cancels recovery screen without any sysd call',
      (tester) async {
        setDesktopViewport(tester);
        debugOverridePyxisOs = true;

        final backend = _RecordingRecoverBackend(initialEntries: [sampleEntry])
          ..readOnly = true
          ..vaultWarning = _degradedWarning;
        final app = PyxisAppController(backend);
        final browser = BrowserController(app);
        addTearDown(() async {
          browser.dispose();
          app.dispose();
          await backend.shutdown();
        });

        await app.pickExistingVault();
        expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
        app.osVault = fatVault;
        app.osExposedUuid = fatVault.uuid;

        var sysdCalled = false;
        Future<Map<String, dynamic>> fakeSysd(
          Map<String, Object?> req, {
          Duration timeout = const Duration(seconds: 5),
        }) async {
          sysdCalled = true;
          return {'result': 'ok'};
        }

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: VaultShell(
              app: app,
              browser: browser,
              onRecoverOsVault: () => unawaited(
                openPyxisOsRecoverScreen(
                  tester.element(find.byType(VaultShell)),
                  controller: app,
                  source: fatVault,
                  existingFolders: const ['Photos'],
                  sysd: fakeSysd,
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.text('Recover this vault…'));
        await tester.pumpAndSettle();
        expect(find.byType(PyxisOsRecoverScreen), findsOneWidget);

        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();

        expect(find.byType(PyxisOsRecoverScreen), findsNothing);
        expect(find.byType(VaultShell), findsOneWidget);
        expect(sysdCalled, isFalse);
        expect(backend.recoverIntoDirCalls, 0);
        expect(app.screen, AppScreen.vault);
        expect(app.osExposedUuid, fatVault.uuid);
      },
    );
  });
}
