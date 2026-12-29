import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/tv/tv_models.dart';
import 'package:pyxis/tv/tv_settings_screen.dart';
import 'package:pyxis/tv/tv_sources_screen.dart';
import 'package:pyxis/tv/tv_theme.dart';

import 'fake_backend.dart';

const _nas = TvRemoteProfile(
  id: 'nas',
  label: 'Home NAS',
  protocol: TvRemoteProtocol.sftp,
  host: 'nas.example.com',
  port: 2222,
  username: 'tv-ro',
  remotePath: '/vaults/home',
  pinnedHostKeySha256: 'SHA256:nas-key',
);

const _cloud = TvRemoteProfile(
  id: 'cloud',
  label: 'Cloud',
  protocol: TvRemoteProtocol.s3,
  host: 'https://s3.example.com',
  username: 'AKIA',
  bucket: 'family',
  region: 'eu-central-1',
  remotePath: 'pack',
  credentialMode: TvCredentialMode.askEveryTime,
);

const _usb = TvUsbVault(
  volumeLabel: 'SANDISK',
  vaultName: 'Travel',
  vaultPath: '/storage/USB1/Travel',
  isPackLayout: false,
);

/// The Sources screen, used with nothing but the keys of a remote.
class _Tv {
  _Tv(this.tester, this.sources);

  final WidgetTester tester;
  final TvSourcesController sources;
  final List<String> opened = [];

  static Future<_Tv> show(
    WidgetTester tester,
    TvSourcesController sources,
  ) async {
    // A 1080p TV.
    tester.view.physicalSize = const Size(1920, 1080);
    tester.view.devicePixelRatio = 2.0;
    addTearDown(tester.view.reset);
    addTearDown(sources.dispose);
    final tv = _Tv(tester, sources);
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPyxisTheme(),
        home: TvSourcesScreen(
          sources: sources,
          onSelectRemote: (p) => tv.opened.add(p.id),
          onSelectUsb: (v) => tv.opened.add(v.vaultName),
          onOpenSettings: () {},
        ),
      ),
    );
    await tester.pumpAndSettle();
    return tv;
  }

  Future<void> press(LogicalKeyboardKey key) async {
    await tester.sendKeyEvent(key);
    await tester.pumpAndSettle();
  }

  Future<void> ok() => press(LogicalKeyboardKey.select);
  Future<void> back() => press(LogicalKeyboardKey.escape);
  Future<void> menu() => press(LogicalKeyboardKey.contextMenu);

  Future<void> holdOk() async {
    await tester.sendKeyDownEvent(LogicalKeyboardKey.select);
    await tester.pump(kTvHoldDelay);
    await tester.sendKeyRepeatEvent(LogicalKeyboardKey.select);
    await tester.pumpAndSettle();
    await tester.sendKeyUpEvent(LogicalKeyboardKey.select);
    await tester.pumpAndSettle();
  }

  /// Goes to a button of a dialog, and presses it.
  Future<void> choose(String label) async {
    for (var i = 0; i < 12 && !isFocused(label); i++) {
      await press(LogicalKeyboardKey.arrowDown);
    }
    expect(isFocused(label), isTrue, reason: 'no way to "$label"');
    await ok();
  }

  /// Whether the button or card with this text has the focus.
  bool isFocused(String text) {
    final focus = FocusManager.instance.primaryFocus?.context;
    if (focus == null) return false;
    return find
        .descendant(
          of: find.byElementPredicate((e) => e == focus),
          matching: find.text(text),
        )
        .evaluate()
        .isNotEmpty;
  }

  bool get hasActions => find.text('Edit connection…').evaluate().isNotEmpty;
}

void main() {
  group('Opening the actions of a vault', () {
    testWidgets('OK opens it, holding OK and Menu show its actions', (
      tester,
    ) async {
      final tv = await _Tv.show(
        tester,
        TvSourcesController(initialRemoteProfiles: const [_nas]),
      );
      expect(tv.isFocused('Home NAS'), isTrue);
      await tv.ok();
      expect(tv.opened, ['nas']);
      expect(tv.hasActions, isFalse);

      for (final show in [tv.holdOk, tv.menu]) {
        await show();
        expect(tv.hasActions, isTrue);
        expect(tv.isFocused('Open'), isTrue);
        expect(tv.opened, ['nas'], reason: 'the key that is let go is no OK');
        await tv.back();
        expect(tv.hasActions, isFalse);
        expect(tv.isFocused('Home NAS'), isTrue);
      }

      await tv.menu();
      await tv.ok();
      expect(tv.opened, ['nas', 'nas']);
    });

    testWidgets('a remote with five buttons gets there with Manage', (
      tester,
    ) async {
      final tv = await _Tv.show(
        tester,
        TvSourcesController(
          initialRemoteProfiles: const [_nas],
          initialUsbVaults: const [_usb],
        ),
      );
      await tv.press(LogicalKeyboardKey.arrowUp);
      for (var i = 0; i < 4 && !tv.isFocused('Manage'); i++) {
        await tv.press(LogicalKeyboardKey.arrowLeft);
      }
      expect(tv.isFocused('Manage'), isTrue);
      await tv.ok();
      expect(tv.isFocused('Done'), isTrue);

      for (var i = 0; i < 4 && !tv.isFocused('Home NAS'); i++) {
        await tv.press(LogicalKeyboardKey.arrowDown);
        await tv.press(LogicalKeyboardKey.arrowLeft);
      }
      expect(tv.isFocused('Home NAS'), isTrue);
      await tv.ok();
      expect(tv.hasActions, isTrue);
      expect(tv.opened, isEmpty);
      await tv.back();
      expect(tv.isFocused('Home NAS'), isTrue);

      // Back ends it, and does not leave the app.
      await tv.back();
      expect(find.text('Manage'), findsOneWidget);
      await tv.ok();
      expect(tv.opened, ['nas']);
    });

    // The same way as in scripts/check-android-emulator.py.
    testWidgets('Scan USB is up and right of a vault, and finds a drive', (
      tester,
    ) async {
      final tv = await _Tv.show(
        tester,
        TvSourcesController(
          initialRemoteProfiles: const [_nas],
          onRefreshUsb: () async => const [_usb],
        ),
      );
      Future<void> goTo(String text, List<LogicalKeyboardKey> arrows) async {
        for (var i = 0; i < 6 && !tv.isFocused(text); i++) {
          await tv.press(arrows[i % arrows.length]);
        }
        expect(tv.isFocused(text), isTrue, reason: 'no way to "$text"');
      }

      await goTo('Scan USB', const [
        LogicalKeyboardKey.arrowUp,
        LogicalKeyboardKey.arrowRight,
      ]);
      await tv.ok();
      await goTo('Travel', const [
        LogicalKeyboardKey.arrowDown,
        LogicalKeyboardKey.arrowLeft,
      ]);
      await tv.ok();
      expect(tv.opened, ['Travel']);
    });

    testWidgets('there is nothing to manage without vaults', (tester) async {
      await _Tv.show(tester, TvSourcesController());
      final manage = tester.widget<TvActionButton>(
        find.widgetWithText(TvActionButton, 'Manage'),
      );
      expect(manage.onPressed, isNull);
    });
  });

  group('Remote vaults', () {
    testWidgets('removing one asks first, and focuses its neighbour', (
      tester,
    ) async {
      final deleted = <String>[];
      final tv = await _Tv.show(
        tester,
        TvSourcesController(
          initialRemoteProfiles: const [_cloud, _nas],
          onDeleteProfile: (id) async => deleted.add(id),
        ),
      );
      await tv.menu();
      await tv.choose('Remove…');
      expect(
        find.text(
          'The vault on the server is not touched. The saved login and the '
          'encrypted cache on this TV are deleted.',
        ),
        findsOneWidget,
      );
      expect(tv.isFocused('Cancel'), isTrue);
      await tv.ok();
      expect(deleted, isEmpty);
      expect(tv.isFocused('Remove…'), isTrue);

      await tv.ok();
      await tv.press(LogicalKeyboardKey.arrowRight);
      expect(tv.isFocused('Remove from TV'), isTrue);
      await tv.ok();
      expect(deleted, ['cloud']);
      expect(find.text('Cloud'), findsNothing);
      expect(tv.isFocused('Home NAS'), isTrue);

      await tv.menu();
      await tv.choose('Remove…');
      await tv.press(LogicalKeyboardKey.arrowRight);
      await tv.ok();
      expect(deleted, ['cloud', 'nas']);
      expect(tv.isFocused('+ Add Remote Vault'), isTrue);
    });

    testWidgets('one that can not be removed stays, and says why', (
      tester,
    ) async {
      final tv = await _Tv.show(
        tester,
        TvSourcesController(
          initialRemoteProfiles: const [_nas],
          onDeleteProfile: (_) async => throw const FfiError(
            code: 'other',
            message: 'Lock the vault first.',
            hint: '',
            detail: '',
          ),
        ),
      );
      await tv.menu();
      await tv.choose('Remove…');
      await tv.press(LogicalKeyboardKey.arrowRight);
      await tv.ok();
      expect(find.textContaining('Lock the vault first.'), findsOneWidget);
      expect(tv.sources.remoteProfiles, [_nas]);
    });

    testWidgets('a pinned one comes first and keeps the focus', (tester) async {
      final calls = <(String, bool)>[];
      final tv = await _Tv.show(
        tester,
        TvSourcesController(
          initialRemoteProfiles: const [_cloud, _nas],
          onSetPinned: (id, pinned) async => calls.add((id, pinned)),
        ),
      );
      List<String> order() => [for (final p in tv.sources.remoteProfiles) p.id];
      await tv.press(LogicalKeyboardKey.arrowRight);
      expect(tv.isFocused('Home NAS'), isTrue);
      await tv.menu();
      await tv.choose('Pin to front');
      expect(order(), ['nas', 'cloud']);
      expect(find.text('Pinned'), findsOneWidget);
      expect(tv.isFocused('Home NAS'), isTrue);

      await tv.menu();
      await tv.choose('Unpin');
      expect(order(), ['cloud', 'nas']);
      expect(tv.isFocused('Home NAS'), isTrue);
      expect(calls, [('nas', true), ('nas', false)]);
    });

    testWidgets('the login is deleted, and asked for to be saved', (
      tester,
    ) async {
      final calls = <(TvCredentialMode, String?)>[];
      final tv = await _Tv.show(
        tester,
        TvSourcesController(
          initialRemoteProfiles: const [_nas],
          onUpdateCredentialMode: (_, mode, {secret}) async =>
              calls.add((mode, secret)),
        ),
      );
      await tv.menu();
      await tv.choose('Switch to Ask every time');
      expect(calls, [(TvCredentialMode.askEveryTime, null)]);
      expect(tv.isFocused('Switch to Save on TV'), isTrue);

      await tv.ok();
      expect(find.text('Server login for "Home NAS"'), findsOneWidget);
      await tv.back();
      expect(calls.length, 1);

      await tv.ok();
      await tester.enterText(
        find.byKey(const Key('tv_server_secret_field')),
        'server-pass',
      );
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pumpAndSettle();
      expect(calls.last, (TvCredentialMode.savedKeystore, 'server-pass'));
      expect(tv.isFocused('Switch to Ask every time'), isTrue);
    });

    testWidgets('a test pins the host key once it is trusted', (tester) async {
      final tested = <String?>[];
      TvRemoteProfile? saved;
      String? savedSecret = 'none yet';
      final unpinned = _nas.copyWith(clearPinnedHostKey: true);
      final tv = await _Tv.show(
        tester,
        TvSourcesController(
          initialRemoteProfiles: [unpinned],
          onTestConnection: (profile, _) async {
            tested.add(profile.pinnedHostKeySha256);
            return profile.pinnedHostKeySha256 == null
                ? const TvConnectionTestResult.challenge(
                    TvHostKeyChallenge(
                      host: 'nas.example.com',
                      port: 2222,
                      keyType: 'ssh-ed25519',
                      fingerprintSha256: 'SHA256:shown',
                      isMismatch: false,
                    ),
                  )
                : const TvConnectionTestResult.success('Connected.');
          },
          onSaveProfile: (profile, secret) async {
            saved = profile;
            savedSecret = secret;
          },
        ),
      );
      await tv.menu();
      await tv.choose('Test connection');
      expect(find.text('Verify SFTP Server Host Key'), findsOneWidget);
      await tv.ok();
      expect(tested, [null, 'SHA256:shown']);
      expect(saved, unpinned.copyWith(pinnedHostKeySha256: 'SHA256:shown'));
      expect(savedSecret, isNull);
      expect(find.text('Connected.'), findsOneWidget);
      expect(tv.isFocused('Test connection'), isTrue);
    });

    testWidgets('a changed host key can not be accepted', (tester) async {
      final tv = await _Tv.show(
        tester,
        TvSourcesController(
          initialRemoteProfiles: const [_nas],
          onTestConnection: (_, _) async =>
              const TvConnectionTestResult.challenge(
                TvHostKeyChallenge(
                  host: 'nas.example.com',
                  port: 2222,
                  keyType: 'ssh-ed25519',
                  fingerprintSha256: 'SHA256:evil',
                  isMismatch: true,
                ),
              ),
          onSaveProfile: (_, _) async => fail('saved'),
        ),
      );
      await tv.menu();
      await tv.choose('Test connection');
      expect(find.text('Trust & Pin Key'), findsNothing);
      await tv.ok();
      expect(find.textContaining('host-key-changed'), findsOneWidget);
    });

    testWidgets('Back cancels a test, and then closes the dialog', (
      tester,
    ) async {
      late Completer<TvConnectionTestResult> server;
      final secrets = <String?>[];
      final tv = await _Tv.show(
        tester,
        TvSourcesController(
          initialRemoteProfiles: const [_cloud],
          onTestConnection: (_, secret) {
            secrets.add(secret);
            return (server = Completer()).future;
          },
          onCancelTest: () => server.completeError(
            const FfiError(
              code: 'cancelled',
              message: 'Cancelled.',
              hint: '',
              detail: '',
            ),
          ),
        ),
      );
      await tv.menu();
      await tv.choose('Test connection');
      // This one is asked for its login every time.
      await tester.enterText(
        find.byKey(const Key('tv_server_secret_field')),
        's3-secret',
      );
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pumpAndSettle();
      expect(secrets, ['s3-secret']);
      expect(tv.isFocused('Testing… (cancel)'), isTrue);

      await tv.back();
      expect(find.text('Connection test cancelled.'), findsOneWidget);
      expect(tv.isFocused('Test connection'), isTrue);
      await tv.back();
      expect(tv.hasActions, isFalse);
      expect(tv.isFocused('Cloud'), isTrue);
    });
  });

  group('Editing a connection', () {
    String fieldText(WidgetTester tester, String key) =>
        tester.widget<TextField>(find.byKey(Key(key))).controller!.text;

    testWidgets('it shows everything but the login, which can stay', (
      tester,
    ) async {
      (TvRemoteProfile, String?)? saved;
      final pinned = _nas.copyWith(pinned: true);
      final tv = await _Tv.show(
        tester,
        TvSourcesController(
          initialRemoteProfiles: [pinned],
          onSaveProfile: (profile, secret) async => saved = (profile, secret),
        ),
      );
      await tv.menu();
      await tv.choose('Edit connection…');
      expect(find.text('Edit Remote Vault'), findsOneWidget);
      expect(fieldText(tester, 'tv_remote_label_field'), 'Home NAS');
      expect(fieldText(tester, 'tv_remote_host_field'), 'nas.example.com');
      expect(fieldText(tester, 'tv_remote_port_field'), '2222');
      expect(fieldText(tester, 'tv_remote_path_field'), '/vaults/home');
      expect(fieldText(tester, 'tv_remote_username_field'), 'tv-ro');
      expect(fieldText(tester, 'tv_remote_secret_field'), isEmpty);
      expect(find.text('Leave empty to keep the saved login'), findsOneWidget);
      expect(find.textContaining('SHA256:nas-key'), findsOneWidget);

      await tester.enterText(
        find.byKey(const Key('tv_remote_label_field')),
        'Attic NAS',
      );
      await tester.tap(find.text('Save Vault'));
      await tester.pumpAndSettle();
      expect(saved, (pinned.copyWith(label: 'Attic NAS'), null));
      expect(tv.sources.remoteProfiles.single.label, 'Attic NAS');
      expect(tv.isFocused('Attic NAS'), isTrue);
    });

    testWidgets('S3 has its bucket and region, and Back changes nothing', (
      tester,
    ) async {
      final tv = await _Tv.show(
        tester,
        TvSourcesController(
          initialRemoteProfiles: const [_cloud],
          onSaveProfile: (_, _) async => fail('saved'),
        ),
      );
      await tv.menu();
      await tv.choose('Edit connection…');
      expect(tv.isFocused('S3-Compatible'), isTrue);
      expect(fieldText(tester, 'tv_remote_bucket_field'), 'family');
      expect(fieldText(tester, 'tv_remote_region_field'), 'eu-central-1');
      expect(find.byKey(const Key('tv_remote_secret_field')), findsNothing);
      await tv.back();
      expect(find.text('Edit Remote Vault'), findsNothing);
      expect(tv.isFocused('Cloud'), isTrue);
    });

    testWidgets('another host has no pinned key, and Rust may want the login', (
      tester,
    ) async {
      final pins = <String?>[];
      final tv = await _Tv.show(
        tester,
        TvSourcesController(
          initialRemoteProfiles: const [_nas],
          onSaveProfile: (profile, secret) async {
            pins.add(profile.pinnedHostKeySha256);
            if (secret == null) {
              throw const FfiError(
                code: 'invalid-input',
                message: 'Enter the server credentials again.',
                hint: '',
                detail: '',
              );
            }
          },
        ),
      );
      await tv.menu();
      await tv.choose('Edit connection…');
      final host = find.byKey(const Key('tv_remote_host_field'));
      await tester.enterText(host, 'vps.example.com');
      await tester.pumpAndSettle();
      expect(find.textContaining('SHA256:nas-key'), findsNothing);
      await tester.tap(find.text('Save Vault'));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Enter the server credentials again.'),
        findsOneWidget,
      );
      expect(tv.sources.remoteProfiles, [_nas]);

      // The address it was pinned for.
      await tester.enterText(host, 'nas.example.com');
      await tester.pumpAndSettle();
      expect(find.textContaining('SHA256:nas-key'), findsOneWidget);

      await tester.enterText(host, 'vps.example.com');
      await tester.enterText(
        find.byKey(const Key('tv_remote_secret_field')),
        'new-login',
      );
      await tester.tap(find.text('Save Vault'));
      await tester.pumpAndSettle();
      expect(pins, [null, null]);
      expect(tv.sources.remoteProfiles.single.host, 'vps.example.com');
    });
  });

  testWidgets('a USB vault can be looked at, but not removed', (tester) async {
    final tv = await _Tv.show(
      tester,
      TvSourcesController(
        initialUsbVaults: const [_usb],
        onOpenUsbVault: (vault) async => FfiFolderInfo(
          path: vault.vaultPath,
          kind: 'vault',
          requiresKeyfile: true,
          hasRecoveryKey: false,
          remote: false,
        ),
      ),
    );
    await tv.press(LogicalKeyboardKey.arrowDown);
    expect(tv.isFocused('Travel'), isTrue);
    await tv.holdOk();
    expect(tv.isFocused('Open read-only'), isTrue);
    expect(find.textContaining('Remove'), findsNothing);
    expect(find.textContaining('Move'), findsNothing);
    await tv.choose('Vault info');
    expect(find.text('Needed to unlock'), findsOneWidget);
    expect(find.text('Recovery key'), findsOneWidget);
    await tv.back();
    expect(tv.isFocused('Travel'), isTrue);
    await tv.menu();
    await tv.ok();
    expect(tv.opened, ['Travel']);
  });

  testWidgets('the settings ask before they remove a vault', (tester) async {
    tester.view.physicalSize = const Size(1920, 1080);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);
    final backend = FakePyxisBackend(platform: 'android');
    final app = PyxisAppController(backend);
    final deleted = <String>[];
    final sources = TvSourcesController(
      initialRemoteProfiles: const [_nas],
      onDeleteProfile: (id) async => deleted.add(id),
    );
    addTearDown(() async {
      sources.dispose();
      app.dispose();
      await backend.shutdown();
    });
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPyxisTheme(),
        home: TvSettingsScreen(app: app, sources: sources, onBack: () {}),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Remove'));
    await tester.pumpAndSettle();
    expect(deleted, isEmpty);
    await tester.tap(find.text('Remove from TV'));
    await tester.pumpAndSettle();
    expect(deleted, ['nas']);
    expect(find.text('No remote vault profiles saved.'), findsOneWidget);
  });
}
