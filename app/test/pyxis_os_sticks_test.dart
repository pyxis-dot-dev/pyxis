import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/pyxis_os_screens.dart';
import 'package:pyxis/platform/pyxis_os_sticks.dart';

import 'fake_backend.dart';

void main() {
  group('F9: pyxisOS boot_medium handling', () {
    test('parseSticksReply reads boot_medium and defaults safely to false', () {
      final sticks = parseSticksReply({
        'result': 'usb_storage',
        'devices': [
          {
            'id': 1,
            'allowed': false,
            'storage_only': true,
            'boot_medium': true,
            'usb_id': '46f4:0001',
            'name': 'QEMU USB HARDDRIVE',
            'serial': 'pxvboot',
            'port': '1-1',
          },
          {
            'id': 2,
            'allowed': false,
            'storage_only': true,
            'boot_medium': false,
            'usb_id': '46f4:0001',
            'name': 'Vault Stick',
            'serial': 'pxvphrase',
            'port': '1-2',
          },
          {
            'id': 3,
            'allowed': false,
            'storage_only': true,
            // Missing boot_medium fails safe to false.
            'usb_id': '1234:5678',
            'name': 'Legacy Reply Stick',
            'serial': 's3',
            'port': '1-3',
          },
        ],
      });

      expect(sticks, hasLength(3));
      expect(sticks[0].bootMedium, isTrue);
      expect(sticks[1].bootMedium, isFalse);
      expect(sticks[2].bootMedium, isFalse);
    });

    testWidgets(
      'PyxisOsSticksPanel hides Use button for boot_medium and focuses the vault stick',
      (tester) async {
        final backend = FakePyxisBackend();
        final controller = PyxisAppController(backend);
        addTearDown(() async {
          controller.dispose();
          await backend.shutdown();
        });

        final allowedIds = <int>[];
        const bootStick = PyxisOsStick(
          id: 1,
          allowed: false,
          storageOnly: true,
          bootMedium: true,
          name: 'QEMU USB HARDDRIVE',
          serial: 'pxvboot',
        );
        const vaultStick = PyxisOsStick(
          id: 2,
          allowed: false,
          storageOnly: true,
          bootMedium: false,
          name: 'My Vault Stick',
          serial: 'pxvphrase',
        );

        var sticks = const [bootStick, vaultStick];
        var volumes = const <PyxisOsVolume>[];

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: Scaffold(
              body: PyxisOsSticksPanel(
                controller: controller,
                loadSticks: () async => sticks,
                allowStickFn: (id) async {
                  allowedIds.add(id);
                  sticks = const [
                    bootStick,
                    PyxisOsStick(
                      id: 2,
                      allowed: true,
                      storageOnly: true,
                      bootMedium: false,
                      name: 'My Vault Stick',
                      serial: 'pxvphrase',
                    ),
                  ];
                  volumes = const [
                    PyxisOsVolume(
                      device: '/dev/sdb1',
                      uuid: '1234-ABCD',
                      filesystem: 'vfat',
                      vaults: [
                        PyxisOsVault(
                          device: '/dev/sdb1',
                          uuid: '1234-ABCD',
                          directory: 'Vault',
                          filesystem: 'vfat',
                        ),
                      ],
                      syncedVaults: ['Synced Vault'],
                    ),
                  ];
                },
                loadVolumes: ({
                  Duration wait = const Duration(seconds: 15),
                  Set<String> known = const {},
                }) async => volumes,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Boot stick gets no "Use ..." button; muted note is shown instead.
        expect(find.text('Use QEMU USB HARDDRIVE'), findsNothing);
        expect(find.text('pyxisOS boot stick (no vaults)'), findsOneWidget);

        // The vault stick gets the "Use ..." button and keyboard focus.
        final vaultButtonFinder = find.widgetWithText(
          OutlinedButton,
          'Use My Vault Stick',
        );
        expect(vaultButtonFinder, findsOneWidget);
        final vaultButton = tester.widget<OutlinedButton>(vaultButtonFinder);
        expect(vaultButton.focusNode?.hasFocus, isTrue);

        // Pressing Enter activates the focused vault stick, never the boot stick.
        await tester.sendKeyEvent(LogicalKeyboardKey.enter);
        await tester.pumpAndSettle();
        expect(allowedIds, [2]);
        expect(find.text('Vault'), findsOneWidget);

        // One for a synced folder is there, but can't be opened.
        final synced = find.widgetWithText(ListTile, 'Synced Vault');
        expect(tester.widget<ListTile>(synced).onTap, isNull);
        expect(find.textContaining("pyxisOS can't open such"), findsOneWidget);
      },
    );

    testWidgets(
      'PyxisOsSticksPanel with only boot_medium offers no Use button and prompts for vault stick',
      (tester) async {
        final backend = FakePyxisBackend();
        final controller = PyxisAppController(backend);
        addTearDown(() async {
          controller.dispose();
          await backend.shutdown();
        });

        await tester.pumpWidget(
          MaterialApp(
            theme: buildPyxisTheme(),
            home: Scaffold(
              body: PyxisOsSticksPanel(
                controller: controller,
                loadSticks: () async => const [
                  PyxisOsStick(
                    id: 1,
                    allowed: false,
                    storageOnly: true,
                    bootMedium: true,
                    name: 'QEMU USB HARDDRIVE',
                    serial: 'pxvboot',
                  ),
                ],
                allowStickFn: (_) async {
                  fail('boot_medium stick must never be allowed from the panel');
                },
                loadVolumes: ({
                  Duration wait = const Duration(seconds: 15),
                  Set<String> known = const {},
                }) async => const [],
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byType(OutlinedButton), findsNothing);
        expect(find.text('Use QEMU USB HARDDRIVE'), findsNothing);
        expect(
          find.text('Plug in the USB stick with your vault.'),
          findsOneWidget,
        );
        expect(find.text('pyxisOS boot stick (no vaults)'), findsOneWidget);
        expect(FocusManager.instance.primaryFocus?.debugLabel, isNot('pyxisOS next step'));
      },
    );
  });
}
