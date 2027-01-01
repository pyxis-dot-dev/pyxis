import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/main.dart';
import 'package:pyxis/media/audio_controller.dart';
import 'package:pyxis/platform/pyxis_tv.dart';
import 'package:pyxis/tv/tv_browser_screen.dart';
import 'package:pyxis/tv/tv_models.dart';
import 'package:pyxis/tv/tv_photo_viewer_screen.dart';
import 'package:pyxis/tv/tv_settings_screen.dart';
import 'package:pyxis/tv/tv_shell.dart';
import 'package:pyxis/tv/tv_sources_screen.dart';
import 'package:pyxis/tv/tv_theme.dart';
import 'package:pyxis/tv/tv_unlock_screen.dart';
import 'package:pyxis/tv/tv_video_player_screen.dart';

import '../fake_backend.dart';

/// The size of a real TV: 1080p with two pixels per dp, so 960x540 dp.
void _setTvViewport(WidgetTester tester) {
  tester.view.physicalSize = const Size(1920, 1080);
  tester.view.devicePixelRatio = 2.0;
  addTearDown(tester.view.reset);
}

Widget _wrapTv(Widget child, {PyxisAppController? app}) {
  if (app == null) {
    return MaterialApp(theme: buildPyxisTheme(), home: child);
  }
  return ListenableBuilder(
    listenable: app,
    builder: (_, _) => MaterialApp(
      theme: buildPyxisTheme(
        brightness: Brightness.dark,
        darkSurface: app.darkSurface,
        accent: app.accentPreset,
      ),
      home: child,
    ),
  );
}

List<FfiEntryInfo> _sampleEntries() => [
  FfiEntryInfo(
    id: 'img1',
    name: 'Trips/beach.jpg',
    size: BigInt.from(204800),
    kind: 'image',
    tags: const ['vacation'],
  ),
  FfiEntryInfo(
    id: 'img2',
    name: 'Trips/mountain.jpg',
    size: BigInt.from(307200),
    kind: 'image',
    tags: const ['vacation', 'nature'],
  ),
  FfiEntryInfo(
    id: 'vid1',
    name: 'movie.mp4',
    size: BigInt.from(15000000),
    kind: 'video',
    tags: const ['cinema'],
  ),
  FfiEntryInfo(
    id: 'aud1',
    name: 'Music/track1.flac',
    size: BigInt.from(5242880),
    kind: 'audio',
    tags: const ['music'],
  ),
  FfiEntryInfo(
    id: 'aud2',
    name: 'Music/track2.flac',
    size: BigInt.from(6291456),
    kind: 'audio',
    tags: const ['music'],
  ),
];

/// Android's font. The one of the tests is about twice as wide, so at a real
/// TV's size it can't show whether things fit.
Future<void> _loadRoboto() async {
  final fonts =
      '${Platform.environment['FLUTTER_ROOT']}/bin/cache/artifacts/material_fonts';
  final loader = FontLoader('Roboto');
  for (final style in ['Regular', 'Medium', 'Bold']) {
    final bytes = File('$fonts/Roboto-$style.ttf').readAsBytesSync();
    loader.addFont(Future.value(ByteData.sublistView(bytes)));
  }
  await loader.load();
}

const _savedProfile = FfiDirectProfile(
  id: '0123456789abcdef0123456789abcdef',
  label: 'Home NAS',
  protocol: 'sftp',
  host: 'nas.local',
  port: 22,
  username: 'ro',
  remotePath: '/vault',
  pathStyle: true,
  pinnedHostKeySha256: 'SHA256:abc',
  credentialMode: 'savedKeystore',
  pinned: false,
);

Future<void> _scrollTo(WidgetTester tester, String text) =>
    tester.scrollUntilVisible(
      find.text(text),
      200,
      scrollable: find.byType(Scrollable).first,
    );

/// One press of Back on a remote control, as Android sees it: it goes back by
/// itself when the key comes up, unless the app handled that.
Future<void> _pressBack(WidgetTester tester) async {
  await tester.sendKeyDownEvent(LogicalKeyboardKey.escape);
  await tester.pump(const Duration(milliseconds: 150));
  if (!await tester.sendKeyUpEvent(LogicalKeyboardKey.escape)) {
    await tester.binding.handlePopRoute();
  }
  await tester.pumpAndSettle();
}

void main() {
  setUpAll(_loadRoboto);
  group('TV platform & models', () {
    test('the cache limit shown is the one that holds', () {
      expect(TvCacheLimit.forBytes(null), TvCacheLimit.gb1);
      for (final limit in TvCacheLimit.values) {
        expect(TvCacheLimit.forBytes(limit.bytes), limit);
      }
      expect(TvCacheLimit.forBytes(5), TvCacheLimit.off);
      expect(TvCacheLimit.forBytes(1 << 40), TvCacheLimit.gb1);
    });

    test('what is kept on the TV is asked for, and a failure is said', () async {
      var kept = 7;
      var fails = false;
      final sources = TvSourcesController(
        initialCacheLimit: TvCacheLimit.mb256,
        onReadCachedBytes: () async => kept,
        onClearCache: () async {
          if (fails) throw const FfiError(code: 'io', message: 'No.', hint: '', detail: '');
          kept = 0;
        },
        onSetCacheLimit: (limit) async {
          if (fails) throw const FfiError(code: 'io', message: 'No.', hint: '', detail: '');
          if (limit == TvCacheLimit.off) kept = 0;
        },
      );
      addTearDown(sources.dispose);
      await sources.refreshCachedBytes();
      expect(sources.cachedCiphertextBytes, 7);

      fails = true;
      await sources.clearCache();
      expect(sources.cachedCiphertextBytes, 7);
      expect(sources.cacheProblem, 'No.');
      await sources.setCacheLimit(TvCacheLimit.off);
      expect(sources.cacheLimit, TvCacheLimit.mb256);
      expect(sources.cachedCiphertextBytes, 7);

      fails = false;
      await sources.setCacheLimit(TvCacheLimit.off);
      expect(sources.cacheLimit, TvCacheLimit.off);
      expect(sources.cachedCiphertextBytes, 0);
      expect(sources.cacheProblem, isNull);
    });

    test('debugPyxisTvOverride controls isPyxisTvActive in tests', () {
      addTearDown(() => debugPyxisTvOverride = null);
      expect(isPyxisTv, isFalse);
      debugPyxisTvOverride = true;
      expect(isPyxisTvActive, isTrue);
      debugPyxisTvOverride = false;
      expect(isPyxisTvActive, isFalse);
    });

    test('TvRemoteProfile.toString redacts username and host-key fingerprint', () {
      const profile = TvRemoteProfile(
        id: 'p1',
        label: 'Home NAS',
        protocol: TvRemoteProtocol.sftp,
        host: 'nas.local',
        port: 2222,
        username: 'secret-user-name',
        remotePath: '/vaults/family',
        pinnedHostKeySha256: 'SHA256:super-secret-fingerprint',
        credentialMode: TvCredentialMode.savedKeystore,
      );
      final text = profile.toString();
      expect(text, contains('Home NAS'));
      expect(text, isNot(contains('secret-user-name')));
      expect(text, isNot(contains('super-secret-fingerprint')));
    });

    test('validateRemoteEndpoint enforces HTTPS for WebDAV and S3', () {
      expect(
        validateRemoteEndpoint(
          TvRemoteProtocol.webdav,
          'http://nas.example.com/dav',
        ),
        contains('HTTPS'),
      );
      expect(
        validateRemoteEndpoint(
          TvRemoteProtocol.s3,
          'http://s3.example.com',
        ),
        contains('HTTPS'),
      );
      expect(
        validateRemoteEndpoint(
          TvRemoteProtocol.webdav,
          'https://nas.example.com/dav',
        ),
        isNull,
      );
      expect(
        validateRemoteEndpoint(TvRemoteProtocol.s3, 'https://s3.example.com'),
        isNull,
      );
      expect(
        validateRemoteEndpoint(TvRemoteProtocol.sftp, 'nas.example.com'),
        isNull,
      );
    });
  });

  group('TvSourcesScreen & Add Remote Vault wizard', () {
    testWidgets('renders remote vault cards, USB vault cards, and Scan USB', (
      tester,
    ) async {
      _setTvViewport(tester);
      var scanned = false;
      TvRemoteProfile? pickedRemote;
      TvUsbVault? pickedUsb;

      final sources = TvSourcesController(
        initialRemoteProfiles: const [
          TvRemoteProfile(
            id: 'r1',
            label: 'NAS SFTP',
            protocol: TvRemoteProtocol.sftp,
            host: 'nas.example.com',
            port: 22,
            username: 'tv-ro',
            remotePath: '/vaults/home',
            credentialMode: TvCredentialMode.savedKeystore,
          ),
          TvRemoteProfile(
            id: 'r2',
            label: 'Cloud R2',
            protocol: TvRemoteProtocol.s3,
            host: 'https://r2.example.com',
            username: 'AKIA-RO',
            bucket: 'family-vault',
            remotePath: 'pack',
            credentialMode: TvCredentialMode.askEveryTime,
          ),
        ],
        initialUsbVaults: const [
          TvUsbVault(
            volumeLabel: 'SANDISK_256',
            vaultName: 'Travel Vault',
            vaultPath: '/storage/USB1/Travel',
            isPackLayout: false,
          ),
        ],
        onRefreshUsb: () async {
          scanned = true;
          return const [
            TvUsbVault(
              volumeLabel: 'SANDISK_256',
              vaultName: 'Travel Vault',
              vaultPath: '/storage/USB1/Travel',
              isPackLayout: false,
            ),
            TvUsbVault(
              volumeLabel: 'SSD_1TB',
              vaultName: 'Archive Pack',
              vaultPath: '/storage/USB2/Archive',
              isPackLayout: true,
            ),
          ];
        },
      );
      addTearDown(sources.dispose);

      await tester.pumpWidget(
        _wrapTv(
          TvSourcesScreen(
            sources: sources,
            onSelectRemote: (p) => pickedRemote = p,
            onSelectUsb: (v) => pickedUsb = v,
            onOpenSettings: () {},
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Remote Vaults'), findsOneWidget);
      expect(find.text('USB Drives'), findsOneWidget);
      expect(find.text('NAS SFTP'), findsOneWidget);
      expect(find.text('SFTP'), findsOneWidget);
      expect(find.text('Saved'), findsOneWidget);
      expect(find.text('Cloud R2'), findsOneWidget);
      expect(find.text('S3'), findsOneWidget);
      expect(find.text('Ask every time'), findsOneWidget);
      await _scrollTo(tester, 'Travel Vault');
      expect(find.text('Travel Vault'), findsOneWidget);
      expect(find.text('SANDISK_256'), findsOneWidget);
      expect(find.text('vault.pxc'), findsOneWidget);

      await tester.tap(find.text('Scan USB'));
      await tester.pumpAndSettle();
      expect(scanned, isTrue);
      expect(find.text('Archive Pack'), findsOneWidget);
      expect(find.text('Pack vault'), findsOneWidget);

      await tester.tap(find.text('NAS SFTP'));
      await tester.pump();
      expect(pickedRemote?.id, 'r1');

      await tester.ensureVisible(find.text('Archive Pack'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Archive Pack'));
      await tester.pump();
      expect(pickedUsb?.vaultName, 'Archive Pack');
    });

    testWidgets(
      'Add Remote wizard: SFTP host-key approval & mismatch refusal with no bypass',
      (tester) async {
        _setTvViewport(tester);
        var returnMismatch = true;
        TvRemoteProfile? savedProfile;
        String? savedSecret;

        final sources = TvSourcesController(
          onTestConnection: (profile, secret) async {
            if (returnMismatch) {
              return const TvConnectionTestResult.challenge(
                TvHostKeyChallenge(
                  host: 'nas.example.com',
                  port: 22,
                  keyType: 'ssh-ed25519',
                  fingerprintSha256: 'SHA256:changed-evil-key',
                  isMismatch: true,
                ),
              );
            }
            return const TvConnectionTestResult.challenge(
              TvHostKeyChallenge(
                host: 'nas.example.com',
                port: 22,
                keyType: 'ssh-ed25519',
                fingerprintSha256: 'SHA256:good-first-connect-key',
                isMismatch: false,
              ),
            );
          },
          onSaveProfile: (profile, secret) async {
            savedProfile = profile;
            savedSecret = secret;
          },
        );
        addTearDown(sources.dispose);

        await tester.pumpWidget(
          _wrapTv(
            TvSourcesScreen(
              sources: sources,
              onSelectRemote: (_) {},
              onSelectUsb: (_) {},
              onOpenSettings: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.text('+ Add Remote Vault'));
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('tv_remote_label_field')),
          'Living Room NAS',
        );
        await tester.enterText(
          find.byKey(const Key('tv_remote_host_field')),
          'nas.example.com',
        );
        await tester.enterText(
          find.byKey(const Key('tv_remote_username_field')),
          'pyxis-ro',
        );
        await tester.enterText(
          find.byKey(const Key('tv_remote_secret_field')),
          'sftp-secret-1234',
        );

        // 1. Mismatch challenge: must refuse with NO "Trust & Pin Key" bypass.
        await tester.tap(find.text('Test connection'));
        await tester.pumpAndSettle();

        expect(
          find.text('SFTP Host Key Changed — Connection Refused'),
          findsOneWidget,
        );
        expect(find.text('SHA256:changed-evil-key'), findsOneWidget);
        expect(find.text('Trust & Pin Key'), findsNothing);
        expect(find.textContaining('Trust anyway'), findsNothing);
        expect(find.text('Close'), findsOneWidget);

        await tester.tap(find.text('Close'));
        await tester.pumpAndSettle();
        expect(find.textContaining('host-key-changed'), findsOneWidget);

        // 2. First-time host-key verification: user confirms & pins fingerprint.
        returnMismatch = false;
        await tester.tap(find.text('Test connection'));
        await tester.pumpAndSettle();

        expect(find.text('Verify SFTP Server Host Key'), findsOneWidget);
        expect(find.text('SHA256:good-first-connect-key'), findsOneWidget);
        await tester.tap(find.text('Trust & Pin Key'));
        await tester.pumpAndSettle();

        expect(
          find.textContaining('Pinned SFTP host key: SHA256:good-first-connect-key'),
          findsOneWidget,
        );

        await tester.tap(find.text('Save Vault'));
        await tester.pumpAndSettle();

        expect(savedProfile, isNotNull);
        expect(savedProfile!.label, 'Living Room NAS');
        expect(savedProfile!.protocol, TvRemoteProtocol.sftp);
        expect(
          savedProfile!.pinnedHostKeySha256,
          'SHA256:good-first-connect-key',
        );
        expect(savedProfile!.credentialMode, TvCredentialMode.savedKeystore);
        expect(savedSecret, 'sftp-secret-1234');
        expect(sources.remoteProfiles.length, 1);
      },
    );

    testWidgets(
      'Add Remote wizard: WebDAV rejects plain HTTP and supports Ask every time',
      (tester) async {
        _setTvViewport(tester);
        TvRemoteProfile? savedProfile;
        String? savedSecret = 'sentinel';

        final sources = TvSourcesController(
          onSaveProfile: (profile, secret) async {
            savedProfile = profile;
            savedSecret = secret;
          },
        );
        addTearDown(sources.dispose);

        await tester.pumpWidget(
          _wrapTv(
            TvSourcesScreen(
              sources: sources,
              onSelectRemote: (_) {},
              onSelectUsb: (_) {},
              onOpenSettings: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.text('+ Add Remote Vault'));
        await tester.pumpAndSettle();

        await tester.tap(find.text('WebDAV (HTTPS)'));
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('tv_remote_label_field')),
          'Nextcloud Vault',
        );
        await tester.enterText(
          find.byKey(const Key('tv_remote_host_field')),
          'http://insecure.example.com/dav',
        );
        await tester.enterText(
          find.byKey(const Key('tv_remote_username_field')),
          'alice',
        );

        // Switch to Ask every time -> secret field disappears.
        await tester.ensureVisible(find.text('Ask every time'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Ask every time'));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('tv_remote_secret_field')), findsNothing);

        // Plain HTTP is refused.
        await tester.tap(find.text('Save Vault'));
        await tester.pumpAndSettle();
        expect(find.textContaining('Only HTTPS endpoints'), findsOneWidget);
        expect(savedProfile, isNull);

        // Fix to HTTPS -> succeeds with null secret.
        await tester.enterText(
          find.byKey(const Key('tv_remote_host_field')),
          'https://cloud.example.com/dav',
        );
        await tester.tap(find.text('Save Vault'));
        await tester.pumpAndSettle();

        expect(savedProfile, isNotNull);
        expect(savedProfile!.protocol, TvRemoteProtocol.webdav);
        expect(savedProfile!.credentialMode, TvCredentialMode.askEveryTime);
        expect(savedSecret, isNull);
      },
    );

    testWidgets('Add Remote wizard: S3 profile captures bucket and access key', (
      tester,
    ) async {
      _setTvViewport(tester);
      TvRemoteProfile? savedProfile;

      final sources = TvSourcesController(
        onSaveProfile: (profile, _) async => savedProfile = profile,
      );
      addTearDown(sources.dispose);

      await tester.pumpWidget(
        _wrapTv(
          TvSourcesScreen(
            sources: sources,
            onSelectRemote: (_) {},
            onSelectUsb: (_) {},
            onOpenSettings: () {},
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.text('+ Add Remote Vault'));
      await tester.pumpAndSettle();

      await tester.tap(find.text('S3-Compatible'));
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('tv_remote_label_field')),
        'Backblaze Vault',
      );
      await tester.enterText(
        find.byKey(const Key('tv_remote_host_field')),
        'https://s3.us-west-004.backblazeb2.com',
      );
      await tester.enterText(
        find.byKey(const Key('tv_remote_bucket_field')),
        'pyxis-tv-bucket',
      );
      await tester.enterText(
        find.byKey(const Key('tv_remote_username_field')),
        '004accesskey',
      );
      await tester.ensureVisible(find.text('Ask every time'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Ask every time'));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Save Vault'));
      await tester.pumpAndSettle();

      expect(savedProfile, isNotNull);
      expect(savedProfile!.protocol, TvRemoteProtocol.s3);
      expect(savedProfile!.bucket, 'pyxis-tv-bucket');
      expect(savedProfile!.endpointSummary, contains('s3://pyxis-tv-bucket'));
    });

    testWidgets(
      'Add Remote wizard: D-pad scrolls past inputs without keyboard trap and Back stays anchored',
      (tester) async {
        _setTvViewport(tester);
        final sources = TvSourcesController();
        addTearDown(sources.dispose);

        await tester.pumpWidget(
          _wrapTv(
            TvSourcesScreen(
              sources: sources,
              onSelectRemote: (_) {},
              onSelectUsb: (_) {},
              onOpenSettings: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.text('+ Add Remote Vault'));
        await tester.pumpAndSettle();

        // Starts focused on SFTP protocol button; D-pad Down moves onto Vault Name
        // in browse mode (no 'Editing' badge, soft keyboard NOT popped up).
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
        await tester.pumpAndSettle();
        expect(find.text('OK to edit'), findsOneWidget);
        expect(find.text('Editing'), findsNothing);
        expect(FocusManager.instance.primaryFocus?.debugLabel, 'Vault Name');

        // Another D-pad Down glides cleanly past Vault Name onto SFTP Host!
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
        await tester.pumpAndSettle();
        expect(FocusManager.instance.primaryFocus?.debugLabel, 'SFTP Host');
        expect(find.text('Editing'), findsNothing);

        // Press Select on SFTP Host -> enters edit mode.
        await tester.sendKeyEvent(LogicalKeyboardKey.select);
        await tester.pumpAndSettle();
        expect(find.text('Editing'), findsOneWidget);

        // Press Back/Escape -> exits edit mode and stays anchored on SFTP Host
        // (never closes the wizard and never jumps back to the top!).
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();
        expect(find.text('Add Remote Vault'), findsOneWidget);
        expect(find.text('Editing'), findsNothing);
        expect(FocusManager.instance.primaryFocus?.debugLabel, 'SFTP Host');

        // D-pad Down continues smoothly to Remote Vault Path -> Username.
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
        await tester.pumpAndSettle();
        expect(
          FocusManager.instance.primaryFocus?.debugLabel,
          'Remote Vault Path',
        );
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
        await tester.pumpAndSettle();
        expect(FocusManager.instance.primaryFocus?.debugLabel, 'Username');
      },
    );

    testWidgets(
      'Add Remote wizard: SFTP supports TV-generated ECDSA P-384 key and USB SSH key without leaking private key to Dart',
      (tester) async {
        _setTvViewport(tester);
        TvRemoteProfile? savedProfile;
        String? savedSecret = 'sentinel';
        String? generatedForId;
        String? stagedPath;

        final sources = TvSourcesController(
          onGenerateSshKey: (profileId) async {
            generatedForId = profileId;
            return 'ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhTestGeneratedTvKey pyxis-tv';
          },
          onListUsbKeyfiles: () async => const [
            TvUsbKeyfile(
              volumeLabel: 'USB_KEYS',
              fileName: 'id_ecdsa',
              filePath: '/storage/USB1/id_ecdsa',
              sizeBytes: 419,
            ),
          ],
          onStageSshKeyFile: (profileId, path, {passphrase}) async {
            stagedPath = path;
            return 'ecdsa-sha2-nistp384 SHA256:UsbKeyFingerprint123';
          },
          onSaveProfile: (profile, secret) async {
            savedProfile = profile;
            savedSecret = secret;
          },
        );
        addTearDown(sources.dispose);

        await tester.pumpWidget(
          _wrapTv(
            TvSourcesScreen(
              sources: sources,
              onSelectRemote: (_) {},
              onSelectUsb: (_) {},
              onOpenSettings: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.text('+ Add Remote Vault'));
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('tv_remote_label_field')),
          'InterServer Storage',
        );
        await tester.enterText(
          find.byKey(const Key('tv_remote_host_field')),
          'storage.example.com',
        );
        await tester.enterText(
          find.byKey(const Key('tv_remote_username_field')),
          'pyxis-ro',
        );

        // 1. Switch to Generate TV SSH Key and generate an ECDSA P-384 keypair.
        await tester.ensureVisible(find.text('Generate TV SSH Key'));
        await tester.tap(find.text('Generate TV SSH Key'));
        await tester.pumpAndSettle();

        await tester.ensureVisible(find.text('Generate P-384 Key'));
        await tester.tap(find.text('Generate P-384 Key'));
        await tester.pumpAndSettle();

        expect(generatedForId, isNotNull);
        expect(
          RegExp(r'^[0-9a-f]{32}$').hasMatch(generatedForId!),
          isTrue,
          reason: 'Profile ID must be 32 lowercase hex matching Rust validation',
        );
        expect(find.byKey(const Key('tv_generated_ssh_pubkey')), findsOneWidget);
        expect(find.textContaining('ecdsa-sha2-nistp384 AAAAE2'), findsOneWidget);

        // 2. Also verify USB SSH key staging flow.
        await tester.ensureVisible(find.text('SSH Key (USB / Paste)'));
        await tester.tap(find.text('SSH Key (USB / Paste)'));
        await tester.pumpAndSettle();

        await tester.ensureVisible(find.text('Pick Key from USB'));
        await tester.tap(find.text('Pick Key from USB'));
        await tester.pumpAndSettle();

        expect(find.text('Select SSH Key File from USB'), findsOneWidget);
        await tester.tap(find.text('id_ecdsa'));
        await tester.pumpAndSettle();

        expect(stagedPath, '/storage/USB1/id_ecdsa');
        expect(find.byKey(const Key('tv_staged_usb_ssh_key')), findsOneWidget);
        expect(
          find.textContaining('SHA256:UsbKeyFingerprint123'),
          findsOneWidget,
        );

        // Saving sends secret == null (private key stays strictly in Rust).
        await tester.tap(find.text('Save Vault'));
        await tester.pumpAndSettle();

        expect(savedProfile, isNotNull);
        expect(savedProfile!.id, generatedForId);
        expect(savedSecret, isNull);
      },
    );

    testWidgets(
      'Add Remote wizard: Test connection keeps D-pad focus usable and focuses Save Vault after success (960x540 TV logical size)',
      (tester) async {
        // Real 1080p Android TV (xhdpi = 2.0x DPR -> 960x540 logical px).
        tester.view.physicalSize = const Size(1920, 1080);
        tester.view.devicePixelRatio = 2.0;
        addTearDown(tester.view.reset);

        var testCalls = 0;
        TvRemoteProfile? savedProfile;

        final sources = TvSourcesController(
          onTestConnection: (profile, secret) async {
            testCalls++;
            // Simulate async network delay so `busy == true` renders a frame.
            await Future<void>.delayed(const Duration(milliseconds: 20));
            if (testCalls == 1) {
              return const TvConnectionTestResult.challenge(
                TvHostKeyChallenge(
                  host: 'vps.example.com',
                  port: 22,
                  keyType: 'ssh-ed25519',
                  fingerprintSha256: 'SHA256:RealServerFingerprint',
                  isMismatch: false,
                ),
              );
            }
            return const TvConnectionTestResult.success(
              'Connected to pack vault.',
            );
          },
          onSaveProfile: (profile, _) async => savedProfile = profile,
        );
        addTearDown(sources.dispose);

        await tester.pumpWidget(
          _wrapTv(
            TvSourcesScreen(
              sources: sources,
              onSelectRemote: (_) {},
              onSelectUsb: (_) {},
              onOpenSettings: () {},
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.text('+ Add Remote Vault'));
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('tv_remote_label_field')),
          'Storage VPS',
        );
        await tester.enterText(
          find.byKey(const Key('tv_remote_host_field')),
          'vps.example.com',
        );
        await tester.enterText(
          find.byKey(const Key('tv_remote_username_field')),
          'pyxis-ro',
        );
        await tester.enterText(
          find.byKey(const Key('tv_remote_secret_field')),
          'server-pass-1234',
        );

        // 1. Trigger first Test connection -> host-key dialog -> Trust & Pin.
        await tester.tap(find.text('Test connection'));
        await tester.pumpAndSettle();
        expect(find.text('Verify SFTP Server Host Key'), findsOneWidget);
        await tester.sendKeyEvent(LogicalKeyboardKey.select);
        await tester.pumpAndSettle();

        // After pinning host key, focus returns directly to Test connection!
        expect(
          FocusManager.instance.primaryFocus?.debugLabel,
          'Test connection',
        );
        expect(
          find.textContaining('Pinned SFTP host key: SHA256:RealServerFingerprint'),
          findsOneWidget,
        );

        // 2. Press Select on D-pad to run Test connection again!
        await tester.sendKeyEvent(LogicalKeyboardKey.select);
        await tester.pumpAndSettle();
        expect(testCalls, 2);
        expect(find.text('Connected to pack vault.'), findsOneWidget);

        // Focus moves automatically to Save Vault so one D-pad Select saves!
        expect(FocusManager.instance.primaryFocus?.debugLabel, 'Save Vault');
        await tester.sendKeyEvent(LogicalKeyboardKey.select);
        await tester.pumpAndSettle();

        expect(savedProfile, isNotNull);
        expect(savedProfile!.label, 'Storage VPS');
        expect(
          savedProfile!.pinnedHostKeySha256,
          'SHA256:RealServerFingerprint',
        );
      },
    );

    testWidgets('Add Remote wizard: a connection test can be cancelled', (
      tester,
    ) async {
      _setTvViewport(tester);
      late Completer<TvConnectionTestResult> server;
      var cancelled = 0;
      final sources = TvSourcesController(
        onTestConnection: (_, _) {
          server = Completer();
          return server.future;
        },
        onCancelTest: () {
          cancelled++;
          server.completeError(
            const FfiError(
              code: 'cancelled',
              message: 'Cancelled.',
              hint: '',
              detail: '',
            ),
          );
        },
      );
      addTearDown(sources.dispose);
      await tester.pumpWidget(
        _wrapTv(
          TvSourcesScreen(
            sources: sources,
            onSelectRemote: (_) {},
            onSelectUsb: (_) {},
            onOpenSettings: () {},
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('+ Add Remote Vault'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('tv_remote_label_field')),
        'Storage VPS',
      );
      await tester.enterText(
        find.byKey(const Key('tv_remote_host_field')),
        'vps.example.com',
      );
      await tester.enterText(
        find.byKey(const Key('tv_remote_username_field')),
        'pyxis-ro',
      );
      await tester.enterText(
        find.byKey(const Key('tv_remote_secret_field')),
        'server-pass-1234',
      );

      // With the button itself, and with Back, which stays on the page.
      for (final key in [
        LogicalKeyboardKey.select,
        LogicalKeyboardKey.escape,
      ]) {
        await tester.tap(find.text('Test connection'));
        await tester.pumpAndSettle();
        expect(find.text('Testing… (cancel)'), findsOneWidget);
        expect(
          FocusManager.instance.primaryFocus?.debugLabel,
          'Test connection',
        );
        await tester.sendKeyEvent(key);
        await tester.pumpAndSettle();
        expect(find.text('Connection test cancelled.'), findsOneWidget);
        expect(find.text('Test connection'), findsOneWidget);
      }
      expect(cancelled, 2);
    });
  });

  group('TvUnlockScreen', () {
    testWidgets(
      'prompts server credential for askEveryTime and clears controllers on submit & cancel',
      (tester) async {
        _setTvViewport(tester);
        final backend = FakePyxisBackend(platform: 'android');
        final app = PyxisAppController(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });

        String? receivedPassphrase;
        String? receivedServerSecret;
        var backedOut = false;

        const profile = TvRemoteProfile(
          id: 'r-ask',
          label: 'Remote SFTP',
          protocol: TvRemoteProtocol.sftp,
          host: 'nas.local',
          port: 22,
          username: 'tv',
          remotePath: '/vault',
          credentialMode: TvCredentialMode.askEveryTime,
        );

        await tester.pumpWidget(
          _wrapTv(
            TvUnlockScreen(
              app: app,
              source: const TvVaultSource.remote(profile),
              onBack: () => backedOut = true,
              onUnlock: ({required passphrase, serverSecret}) async {
                receivedPassphrase = passphrase;
                receivedServerSecret = serverSecret;
                return false;
              },
            ),
            app: app,
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('Remote SFTP'), findsOneWidget);
        expect(find.text('SFTP'), findsOneWidget);
        expect(
          find.byKey(const Key('tv_unlock_server_secret_field')),
          findsOneWidget,
        );

        await tester.enterText(
          find.byKey(const Key('tv_unlock_server_secret_field')),
          'ssh-pass-999',
        );
        await tester.enterText(
          find.byKey(const Key('tv_unlock_passphrase_field')),
          'vault-pass-999',
        );

        await tester.tap(find.text('Unlock'));
        await tester.pumpAndSettle();

        expect(receivedServerSecret, 'ssh-pass-999');
        expect(receivedPassphrase, 'vault-pass-999');

        // Both secret fields must be immediately cleared on submit.
        final serverField = tester.widget<TextField>(
          find.byKey(const Key('tv_unlock_server_secret_field')),
        );
        final passField = tester.widget<TextField>(
          find.byKey(const Key('tv_unlock_passphrase_field')),
        );
        expect(serverField.controller!.text, isEmpty);
        expect(passField.controller!.text, isEmpty);

        // Re-enter secrets and press Cancel: controllers clear and onBack fires.
        await tester.enterText(
          find.byKey(const Key('tv_unlock_server_secret_field')),
          'temp-secret',
        );
        await tester.enterText(
          find.byKey(const Key('tv_unlock_passphrase_field')),
          'temp-pass',
        );
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();

        expect(backedOut, isTrue);
        expect(serverField.controller!.text, isEmpty);
        expect(passField.controller!.text, isEmpty);
      },
    );

    testWidgets('shows TV guidance for not-enough-memory error & USB keyfile picker', (
      tester,
    ) async {
      _setTvViewport(tester);
      final backend = FakePyxisBackend(platform: 'android')
        ..requiresKeyfile = true;
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      const usb = TvUsbVault(
        volumeLabel: 'USB_DRIVE',
        vaultName: 'Family Archive',
        vaultPath: '/storage/USB/Family',
        isPackLayout: false,
      );

      await tester.pumpWidget(
        _wrapTv(
          TvUnlockScreen(
            app: app,
            source: const TvVaultSource.usb(usb),
            requiresKeyfileOverride: true,
            onBack: () {},
          ),
          app: app,
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('USB Read-Only'), findsOneWidget);
      expect(find.text('Select USB Keyfile'), findsOneWidget);

      await tester.tap(find.text('Select USB Keyfile'));
      await tester.pumpAndSettle();
      expect(find.text('usb.key'), findsOneWidget);

      app.setError(
        const FfiError(
          code: 'not-enough-memory',
          message: 'Not enough memory to unlock.',
          hint: '',
          detail: '',
        ),
      );
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Balanced (64 MiB)'),
        findsOneWidget,
      );
    });
  });

  group('The TV app as a whole', () {
    // The real wiring of main.dart, down to the backend.
    Future<FakePyxisBackend> start(WidgetTester tester) async {
      _setTvViewport(tester);
      debugPyxisTvOverride = true;
      addTearDown(() => debugPyxisTvOverride = null);
      final backend = FakePyxisBackend(platform: 'android');
      backend.directProfiles.add(_savedProfile);
      await tester.pumpWidget(PyxisApp(backend: backend));
      await tester.pumpAndSettle();
      return backend;
    }

    testWidgets('the settings show what holds, and change it for all vaults', (
      tester,
    ) async {
      _setTvViewport(tester);
      debugPyxisTvOverride = true;
      addTearDown(() => debugPyxisTvOverride = null);
      // As it was left the last time.
      final backend = FakePyxisBackend(platform: 'android')
        ..remoteCacheLimitBytes = TvCacheLimit.mb256.bytes
        ..cachedBytesOfAll = 128 * 1024 * 1024;
      await tester.pumpWidget(PyxisApp(backend: backend));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();
      expect(find.text('Cached ciphertext: 128 MB'), findsOneWidget);
      final chosen = tester.widget<TvActionButton>(
        find.widgetWithText(TvActionButton, '256 MiB'),
      );
      expect(chosen.selected, isTrue);

      // No vault is open.
      await tester.tap(find.text('Delete cached ciphertext'));
      await tester.pumpAndSettle();
      expect(backend.cachedBytesOfAll, 0);
      expect(find.text('Cached ciphertext: 0 B'), findsOneWidget);
      await tester.tap(find.text('Off (RAM only)'));
      await tester.pumpAndSettle();
      expect(backend.remoteCacheLimitBytes, 0);
    });

    testWidgets('a vault that can not be opened says why', (tester) async {
      final backend = await start(tester);
      backend.nextError = const FfiError(
        code: 'host-key-changed',
        message: 'The host key is another one.',
        hint: 'Do not connect.',
        detail: '',
      );
      await tester.tap(find.text('Home NAS'));
      await tester.pumpAndSettle();
      expect(find.text('The host key is another one.'), findsOneWidget);
      expect(find.text('Do not connect.'), findsOneWidget);
      expect(find.text('Vault Passphrase'), findsNothing);

      // The next try starts clean.
      await tester.tap(find.text('Home NAS'));
      await tester.pumpAndSettle();
      expect(find.text('The host key is another one.'), findsNothing);
      expect(find.text('Vault Passphrase'), findsOneWidget);
    });

    testWidgets('one press of Back goes back one step', (tester) async {
      final backend = await start(tester);
      var left = 0;
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'SystemNavigator.pop') left++;
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
      );

      final startScreen = find.text('+ Add Remote Vault');
      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();
      expect(startScreen, findsNothing);
      await _pressBack(tester);
      expect(startScreen, findsOneWidget);
      expect(left, 0);

      // Out of a text field first, with what is in it, then out of the page.
      await tester.tap(startScreen);
      await tester.pumpAndSettle();
      final name = find.widgetWithText(TvTextField, 'Vault Name');
      await tester.tap(name);
      await tester.pumpAndSettle();
      await tester.enterText(name, 'Attic');
      await tester.pumpAndSettle();
      expect(find.text('Editing'), findsOneWidget);
      await _pressBack(tester);
      expect(find.text('Editing'), findsNothing);
      expect(find.text('Attic'), findsOneWidget);
      await _pressBack(tester);
      expect(name, findsNothing);
      expect(startScreen, findsOneWidget);
      expect(left, 0);

      // Also if nothing has the focus, as while a vault opens.
      for (final unfocus in [false, true]) {
        await tester.tap(find.text('Home NAS'));
        await tester.pumpAndSettle();
        expect(startScreen, findsNothing);
        // The passphrase is what is needed first, and has the focus.
        expect(find.text('OK to edit'), findsOneWidget);
        if (unfocus) FocusManager.instance.primaryFocus!.unfocus();
        await _pressBack(tester);
        expect(startScreen, findsOneWidget);
        expect(left, 0);
      }

      // Nothing is left to go back to, so Android closes the app.
      await _pressBack(tester);
      expect(left, 1);
      expect(backend.lockCalls, 0);
    });

    testWidgets('a TV that can not keep a login safe says what to do', (
      tester,
    ) async {
      final backend = await start(tester);
      await tester.tap(find.text('+ Add Remote Vault'));
      await tester.pumpAndSettle();
      for (final (label, text) in [
        ('Vault Name', 'Attic'),
        ('SFTP Host', 'attic.local'),
        ('Username', 'ro'),
        ('SSH Password', 'only-for-the-server'),
      ]) {
        await _scrollTo(tester, label);
        await tester.enterText(find.widgetWithText(TvTextField, label), text);
      }
      backend.nextError = const FfiError(
        code: 'not-on-this-device',
        message: 'Hardware-backed Android Keystore is required.',
        hint: 'Use Pyxis on a computer for this.',
        detail: '',
      );
      await tester.tap(find.text('Save Vault'));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('is required. Choose "Ask every time" instead'),
        findsOneWidget,
      );
      expect(find.textContaining('on a computer'), findsNothing);
      expect(backend.directProfiles, hasLength(1));
    });

    testWidgets('a slow server shows that it is asked, and can be cancelled', (
      tester,
    ) async {
      final backend = await start(tester);
      // Leaves the card for adding one, and finds that of the vault.
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
      await tester.pumpAndSettle();
      final card = FocusManager.instance.primaryFocus;

      for (final cancel in [
        LogicalKeyboardKey.select,
        LogicalKeyboardKey.escape,
      ]) {
        final server = Completer<void>();
        backend
          ..remoteAnswer = server.future
          ..cancelCalls = 0;
        await tester.sendKeyEvent(LogicalKeyboardKey.select);
        await tester.pumpAndSettle();
        expect(find.text('Opening "Home NAS"…'), findsOneWidget);

        await tester.sendKeyEvent(cancel);
        expect(backend.cancelCalls, 1);
        backend.nextError = const FfiError(
          code: 'cancelled',
          message: 'Cancelled.',
          hint: '',
          detail: '',
        );
        server.complete();
        await tester.pumpAndSettle();
        expect(find.text('Opening "Home NAS"…'), findsNothing);
        expect(find.text('Cancelled.'), findsNothing);
        expect(FocusManager.instance.primaryFocus, card);
      }
    });

    testWidgets('Scan USB asks for access first, then finds the drive', (
      tester,
    ) async {
      _setTvViewport(tester);
      var allowed = false;
      var asked = 0;
      final sources = TvSourcesController(
        onAskForUsbAccess: () async {
          asked++;
          return allowed;
        },
        onRefreshUsb: () async => [
          if (allowed)
            const TvUsbVault(
              volumeLabel: 'STICK',
              vaultName: 'Holidays',
              vaultPath: '/storage/1234-ABCD/Holidays',
              isPackLayout: false,
            ),
        ],
      );
      addTearDown(sources.dispose);
      await tester.pumpWidget(
        _wrapTv(
          TvSourcesScreen(
            sources: sources,
            onSelectRemote: (_) {},
            onSelectUsb: (_) {},
            onOpenSettings: () {},
          ),
        ),
      );
      // The look at the start of the app does not ask.
      await sources.refreshUsb();
      expect(asked, 0);

      await tester.tap(find.text('Scan USB'));
      await tester.pumpAndSettle();
      expect(asked, 1);
      expect(find.textContaining('allow Pyxis TV'), findsOneWidget);

      // Back from Android's settings.
      allowed = true;
      sources.onResumed();
      await tester.pumpAndSettle();
      expect(asked, 1);
      expect(find.textContaining('allow Pyxis TV'), findsNothing);
      await _scrollTo(tester, 'Holidays');
      expect(find.text('Holidays'), findsOneWidget);
    });

    testWidgets('a keyfile comes from a USB drive, for each kind of login', (
      tester,
    ) async {
      for (final mode in TvCredentialMode.values) {
        _setTvViewport(tester);
        final backend = FakePyxisBackend(platform: 'android')
          ..requiresKeyfile = true
          ..activeKeyfile = 'my.key';
        backend.directProfiles.add(_savedProfile);
        final app = PyxisAppController(backend);
        final sources = TvSourcesController(
          initialRemoteProfiles: [
            TvRemoteProfile.fromFfi(
              _savedProfile,
            ).copyWith(credentialMode: mode),
          ],
          onOpenRemoteVault: (profile, {serverSecret}) async =>
              await app.selectDirectRemoteVault(profile.id)
              ? app.pendingFolder
              : null,
          onListUsbKeyfiles: () async => const [
            TvUsbKeyfile(
              volumeLabel: 'STICK',
              fileName: 'my.key',
              filePath: '/storage/1234-ABCD/my.key',
              sizeBytes: 64,
            ),
          ],
        );
        await tester.pumpWidget(
          _wrapTv(
            TvPyxisShell(key: ValueKey(mode), app: app, sources: sources),
            app: app,
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Home NAS'));
        await tester.pumpAndSettle();

        Future<void> unlock() async {
          if (mode == TvCredentialMode.askEveryTime) {
            await tester.enterText(
              find.byKey(const Key('tv_unlock_server_secret_field')),
              'server-password',
            );
          }
          await tester.enterText(
            find.byKey(const Key('tv_unlock_passphrase_field')),
            backend.password!,
          );
          await tester.testTextInput.receiveAction(TextInputAction.done);
          await tester.pumpAndSettle();
        }

        // Without a saved login, only the server can say that it needs one.
        if (mode == TvCredentialMode.askEveryTime) {
          expect(find.text('Select USB Keyfile'), findsNothing);
          await unlock();
          expect(app.screen, AppScreen.unlock);
        }
        await tester.ensureVisible(find.text('Select USB Keyfile'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Select USB Keyfile'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('my.key'));
        await tester.pumpAndSettle();
        await unlock();
        expect(app.screen, AppScreen.vault, reason: '$mode: ${app.error}');

        await tester.pumpWidget(const SizedBox());
        sources.dispose();
        app.dispose();
        await backend.shutdown();
      }
    });
  });

  group('TvBrowserScreen (strictly read-only)', () {
    testWidgets(
      'supports folder navigation, tags, search, sync notice, and exposes ZERO mutation actions',
      (tester) async {
        _setTvViewport(tester);
        final backend = FakePyxisBackend(
          platform: 'android',
          initialEntries: _sampleEntries(),
          initialFolders: const ['Trips', 'Music'],
        )..readOnly = true;
        final app = PyxisAppController(backend);
        final browser = BrowserController(app);
        addTearDown(() async {
          browser.dispose();
          app.dispose();
          await backend.shutdown();
        });

        await app.openKnownVault('/storage/USB/Family');
        await app.unlockWithPassword('correct-horse-battery');

        FfiEntryInfo? openedPhoto;
        FfiEntryInfo? openedVideo;

        const profile = TvRemoteProfile(
          id: 'r1',
          label: 'Remote Vault',
          protocol: TvRemoteProtocol.sftp,
          host: 'nas.local',
          username: 'ro',
          remotePath: '/vault',
        );

        await tester.pumpWidget(
          _wrapTv(
            TvBrowserScreen(
              app: app,
              browser: browser,
              source: const TvVaultSource.remote(profile),
              syncStatus: FfiSyncStatus(
                unread: BigInt.one,
                others: BigInt.one,
                missing: const ['vid1'],
                bothKept: const [],
              ),
              onOpenVideo: (e) => openedVideo = e,
              onOpenPhoto: (e) => openedPhoto = e,
              onOpenAudio: (_) {},
              onOpenSettings: () {},
              onLock: () {},
            ),
            app: app,
          ),
        );
        await tester.pumpAndSettle();

        // Sync-state banner and Read-only badge are visible.
        expect(find.byKey(const Key('tv_sync_status_banner')), findsOneWidget);
        expect(find.text('Read-only'), findsOneWidget);
        expect(find.text('Look for changes'), findsOneWidget);

        // Verify ZERO mutation / export controls exist anywhere.
        for (final forbidden in const [
          'Add files',
          'Add folder',
          'Import',
          'Rename',
          'Move',
          'Delete',
          'Edit tags',
          'Export',
          'Save to device',
          'Create archive',
          'Rekey',
          'Merge',
          'New folder',
          'New note',
        ]) {
          expect(
            find.text(forbidden),
            findsNothing,
            reason: 'TV browser must never expose "$forbidden"',
          );
        }

        // Open Trips folder.
        await tester.tap(find.text('Trips'));
        await tester.pumpAndSettle();
        expect(browser.currentFolder, 'Trips');
        expect(find.text('Up one folder'), findsOneWidget);
        expect(find.text('beach.jpg'), findsOneWidget);
        expect(find.text('mountain.jpg'), findsOneWidget);

        // Open photo via D-pad / tap.
        await tester.tap(find.text('beach.jpg'));
        await tester.pump();
        expect(openedPhoto?.id, 'img1');

        // Go back up one folder.
        await tester.tap(find.text('Up one folder'));
        await tester.pumpAndSettle();
        expect(browser.currentFolder, isEmpty);

        // Open video.
        await tester.tap(find.text('movie.mp4'));
        await tester.pump();
        expect(openedVideo?.id, 'vid1');

        // Filter by tag.
        await tester.tap(find.text('Tags'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('nature (1)'));
        await tester.pumpAndSettle();
        expect(find.text('mountain.jpg'), findsOneWidget);
        expect(find.text('movie.mp4'), findsNothing);

        // Search filter.
        await tester.tap(find.text('All Files'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Search'));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('tv_browser_search_field')),
          'track2',
        );
        await tester.pumpAndSettle();
        expect(find.text('track2.flac'), findsOneWidget);
        expect(find.text('movie.mp4'), findsNothing);
      },
    );
  });

  group('TvVideoPlayerScreen, TvPhotoViewerScreen & TvAudioPlayerScreen', () {
    testWidgets('Video player handles D-pad seek, drawer, and Back dismisses HUD then exits', (
      tester,
    ) async {
      _setTvViewport(tester);
      final backend = FakePyxisBackend(
        platform: 'android',
        initialEntries: _sampleEntries(),
      );
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });
      await app.openKnownVault('/tmp/v');
      await app.unlockWithPassword('correct-horse-battery');

      final videoEntry = _sampleEntries()[2];

      await tester.pumpWidget(
        _wrapTv(
          Builder(
            builder: (context) => Scaffold(
              body: Center(
                child: ElevatedButton(
                  onPressed: () {
                    Navigator.of(context).push(
                      MaterialPageRoute<void>(
                        builder: (_) => TvVideoPlayerScreen(
                          app: app,
                          playlist: [videoEntry],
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
          app: app,
        ),
      );
      await tester.tap(find.text('OPEN_VIDEO'));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('tv_video_hud')), findsOneWidget);
      expect(app.autoLock.isPlaying, isTrue);

      // Right arrow seeks +10s.
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowRight);
      await tester.pump();
      expect(find.text('+10s'), findsOneWidget);

      // Up arrow opens options drawer.
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowUp);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('tv_video_options_drawer')), findsOneWidget);

      // Back closes drawer first, then hides HUD, then pops player.
      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('tv_video_options_drawer')), findsNothing);
      expect(find.byKey(const Key('tv_video_hud')), findsOneWidget);

      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('tv_video_hud')), findsNothing);

      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await tester.pumpAndSettle();
      expect(find.text('OPEN_VIDEO'), findsOneWidget);
    });

    test('tvScrubRateForHold escalates across tiers and caps for short clips', () {
      const twoHours = Duration(hours: 2);
      final t1 = tvScrubRateForHold(const Duration(milliseconds: 200), twoHours);
      final t2 = tvScrubRateForHold(const Duration(milliseconds: 1500), twoHours);
      final t3 = tvScrubRateForHold(const Duration(milliseconds: 3000), twoHours);
      final t4 = tvScrubRateForHold(const Duration(milliseconds: 4500), twoHours);
      final t5 = tvScrubRateForHold(const Duration(seconds: 7), twoHours);
      expect(t1.tierLabel, '1x');
      expect(t2.tierLabel, '2x');
      expect(t3.tierLabel, '3x');
      expect(t4.tierLabel, '4x');
      expect(t5.tierLabel, '5x');
      expect(t1.secondsPerSecond, lessThan(t2.secondsPerSecond));
      expect(t2.secondsPerSecond, lessThan(t3.secondsPerSecond));
      expect(t3.secondsPerSecond, lessThan(t4.secondsPerSecond));
      expect(t4.secondsPerSecond, lessThan(t5.secondsPerSecond));

      // On a short 2-minute clip, top tier is capped proportionally (~12 s/s).
      final shortCap = tvScrubRateForHold(
        const Duration(seconds: 8),
        const Duration(minutes: 2),
      );
      expect(shortCap.secondsPerSecond, lessThanOrEqualTo(15.0));

      expect(formatTvSeekDelta(const Duration(seconds: 10)), '+10s');
      expect(formatTvSeekDelta(const Duration(seconds: -90)), '-1m 30s');
      expect(formatTvSeekDelta(const Duration(hours: 1, minutes: 2, seconds: 5)), '+1h 02m 05s');
    });

    testWidgets(
      'Video player accelerates when holding D-pad Right, commits on release, stacks rapid taps, and cancels on Back',
      (tester) async {
        _setTvViewport(tester);
        final backend = FakePyxisBackend(
          platform: 'android',
          initialEntries: _sampleEntries(),
        );
        final app = PyxisAppController(backend);
        addTearDown(() async {
          app.dispose();
          await backend.shutdown();
        });
        await app.openKnownVault('/tmp/v');
        await app.unlockWithPassword('correct-horse-battery');

        final videoEntry = _sampleEntries()[2];
        await tester.pumpWidget(
          _wrapTv(
            TvVideoPlayerScreen(
              app: app,
              playlist: [videoEntry],
              initialIndex: 0,
            ),
            app: app,
          ),
        );
        await tester.pumpAndSettle();

        // 1. Rapid taps stack cleanly: +10s -> +20s -> +30s.
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowRight);
        await tester.pump(const Duration(milliseconds: 100));
        expect(find.text('+10s'), findsOneWidget);
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowRight);
        await tester.pump(const Duration(milliseconds: 100));
        expect(find.text('+20s'), findsOneWidget);
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowRight);
        await tester.pump(const Duration(milliseconds: 100));
        expect(find.text('+30s'), findsOneWidget);

        // Let rapid-tap window expire.
        await tester.pump(const Duration(seconds: 1));

        // 2. Hold Right for 3.5s -> accelerates smoothly into 3x scrub tier!
        await tester.sendKeyDownEvent(LogicalKeyboardKey.arrowRight);
        await tester.pump(const Duration(milliseconds: 3500));
        expect(find.textContaining('Scrubbing ⏩ 3x'), findsOneWidget);
        expect(find.byKey(const Key('tv_video_seek_badge')), findsOneWidget);

        // Release -> commits target cleanly and shows formatted position (> 2 min).
        await tester.sendKeyUpEvent(LogicalKeyboardKey.arrowRight);
        await tester.pump(const Duration(milliseconds: 50));
        expect(find.textContaining('Scrubbing'), findsNothing);
        // Position jumped well past 30s (at 3.5s hold we passed 1x + 2x + into 3x).
        expect(find.text('0:30'), findsNothing);

        // 3. Hold Left then press Back -> cancels scrub without closing player.
        await tester.pump(const Duration(seconds: 1));
        await tester.sendKeyDownEvent(LogicalKeyboardKey.arrowLeft);
        await tester.pump(const Duration(milliseconds: 1600));
        expect(find.textContaining('Scrubbing ⏪'), findsOneWidget);

        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pump();
        expect(find.textContaining('Scrubbing'), findsNothing);
        expect(find.byKey(const Key('tv_video_hud')), findsOneWidget);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.arrowLeft);
        await tester.pumpAndSettle();
      },
    );

    testWidgets(
      'Exiting video with Back stays on vault browser and root Back requires deliberate second press to lock',
      (tester) async {
        _setTvViewport(tester);
        final backend = FakePyxisBackend(
          platform: 'android',
          initialEntries: _sampleEntries(),
        )..readOnly = true;
        final app = PyxisAppController(backend);
        final browser = BrowserController(app);
        addTearDown(() async {
          browser.dispose();
          app.dispose();
          await backend.shutdown();
        });
        await app.openKnownVault('/tmp/v');
        await app.unlockWithPassword('correct-horse-battery');

        await tester.pumpWidget(
          _wrapTv(TvPyxisShell(app: app, browser: browser), app: app),
        );
        await tester.pumpAndSettle();

        // Open video from browser.
        await tester.tap(find.text('movie.mp4'));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('tv_video_hud')), findsOneWidget);

        // Press Back once (hide HUD) and again (exit video).
        await _pressBack(tester);
        expect(find.byKey(const Key('tv_video_hud')), findsNothing);

        await _pressBack(tester);
        // Must still be unlocked on the vault browser, never kicked to home!
        expect(app.screen, AppScreen.vault);
        expect(find.text('movie.mp4'), findsOneWidget);
        expect(find.textContaining('Press Back again to lock'), findsNothing);

        // One accidental extra Back press at root must NOT lock the vault.
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pump(const Duration(milliseconds: 100));
        expect(app.screen, AppScreen.vault);
        expect(find.textContaining('Press Back again to lock'), findsOneWidget);

        // Bounce within 350ms still must NOT lock.
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pump(const Duration(milliseconds: 100));
        expect(app.screen, AppScreen.vault);

        // Deliberate second press after debounce locks cleanly.
        await tester.pump(const Duration(milliseconds: 400));
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();
        expect(app.screen, AppScreen.start);
      },
    );

    testWidgets('Photo viewer supports D-pad prev/next, slideshow toggle, overlay, and exit', (
      tester,
    ) async {
      _setTvViewport(tester);
      final backend = FakePyxisBackend(
        platform: 'android',
        initialEntries: _sampleEntries(),
      );
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });
      await app.openKnownVault('/tmp/v');
      await app.unlockWithPassword('correct-horse-battery');

      final photos = _sampleEntries().where((e) => e.kind == 'image').toList();

      await tester.pumpWidget(
        _wrapTv(
          Builder(
            builder: (context) => Scaffold(
              body: Center(
                child: ElevatedButton(
                  onPressed: () {
                    Navigator.of(context).push(
                      MaterialPageRoute<void>(
                        builder: (_) => TvPhotoViewerScreen(
                          app: app,
                          images: photos,
                          initialIndex: 0,
                        ),
                      ),
                    );
                  },
                  child: const Text('OPEN_PHOTOS'),
                ),
              ),
            ),
          ),
          app: app,
        ),
      );
      await tester.tap(find.text('OPEN_PHOTOS'));
      await tester.pumpAndSettle();

      expect(find.text('beach.jpg'), findsWidgets);
      expect(find.text('1 / 2'), findsOneWidget);
      expect(find.text('Slideshow OFF'), findsOneWidget);

      // Next photo with Arrow Right.
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowRight);
      await tester.pumpAndSettle();
      expect(find.text('mountain.jpg'), findsWidgets);
      expect(find.text('2 / 2'), findsOneWidget);

      // Previous photo with Arrow Left.
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
      await tester.pumpAndSettle();
      expect(find.text('1 / 2'), findsOneWidget);

      // Select toggles slideshow ON.
      await tester.sendKeyEvent(LogicalKeyboardKey.select);
      await tester.pump();
      expect(find.textContaining('Slideshow ON'), findsOneWidget);
      expect(app.autoLock.isPlaying, isTrue);

      // Arrow Up reveals info / interval overlay.
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowUp);
      await tester.pump();
      expect(find.byKey(const Key('tv_photo_info_overlay')), findsOneWidget);

      // Escape exits cleanly and turns off slideshow playing source.
      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await tester.pumpAndSettle();
      expect(find.text('OPEN_PHOTOS'), findsOneWidget);
    });

    testWidgets('a slideshow locks after the idle time if the user wants that', (
      tester,
    ) async {
      _setTvViewport(tester);
      var now = 1000000;
      final photos = _sampleEntries().where((e) => e.kind == 'image').toList();
      final backend = FakePyxisBackend(
        platform: 'android',
        initialEntries: photos,
      );
      final app = PyxisAppController(backend, nowMs: () => now);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });
      await tester.pumpWidget(
        _wrapTv(
          TvPhotoViewerScreen(
            app: app,
            images: photos,
            initialIndex: 0,
            autoStartSlideshow: true,
          ),
          app: app,
        ),
      );
      for (final keepsUnlocked in [true, false]) {
        app.autoLock.configure(
          autoLockMinutes: 1,
          playbackKeepsUnlocked: keepsUnlocked,
        );
        app.autoLock.setUnlocked(true);
        app.autoLock.setPlayingSource('slideshow', true);
        // Slides change every 5 seconds.
        for (var i = 0; i < 12; i++) {
          now += 5000;
          await tester.pump(const Duration(seconds: 5));
        }
        expect(app.autoLock.isUnlocked, keepsUnlocked);
      }
      await tester.pumpWidget(const SizedBox());
      await tester.pumpAndSettle();
    });

    testWidgets('Full-screen audio player controls and Lock teardown in TvPyxisShell', (
      tester,
    ) async {
      _setTvViewport(tester);
      final backend = FakePyxisBackend(
        platform: 'android',
        initialEntries: _sampleEntries(),
        initialFolders: const ['Music'],
      );
      final app = PyxisAppController(backend);
      final sources = TvSourcesController(
        initialUsbVaults: const [
          TvUsbVault(
            volumeLabel: 'USB_AUDIO',
            vaultName: 'Music Vault',
            vaultPath: '/storage/USB/Music',
            isPackLayout: false,
          ),
        ],
      );
      addTearDown(() async {
        sources.dispose();
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        _wrapTv(TvPyxisShell(app: app, sources: sources), app: app),
      );
      await tester.pumpAndSettle();

      // Open USB vault -> Unlock -> Browser -> Music folder -> track1.flac
      await tester.tap(find.text('Music Vault'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('tv_unlock_passphrase_field')),
        'correct-horse-battery',
      );
      await tester.tap(find.text('Unlock'));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Music'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('track1.flac'));
      await tester.pumpAndSettle();

      expect(find.text('Now Playing'), findsOneWidget);
      expect(find.text('Queue (2)'), findsOneWidget);
      expect(app.audio.isPlaying, isTrue);
      expect(app.audio.currentTrack?.id, 'aud1');

      // Toggle pause, next track, shuffle, repeat.
      await tester.tap(find.text('Pause'));
      await tester.pump();
      expect(app.audio.isPlaying, isFalse);

      await tester.tap(find.text('Next'));
      await tester.pump();
      expect(app.audio.currentTrack?.id, 'aud2');

      await tester.tap(find.text('Shuffle: Off'));
      await tester.pump();
      expect(app.audio.shuffle, isTrue);

      await tester.tap(find.text('Repeat: Off'));
      await tester.pump();
      expect(app.audio.repeatMode, AudioRepeatMode.all);

      // Trigger vault Lock while audio viewer is pushed: audio stops and shell
      // pops back to the Sources home screen.
      await app.lockVault();
      await tester.pumpAndSettle();

      expect(app.audio.isActive, isFalse);
      expect(app.audio.isPlaying, isFalse);
      expect(find.text('Now Playing'), findsNothing);
      expect(find.text('Remote Vaults'), findsOneWidget);
    });
  });

  group('TvSettingsScreen', () {
    testWidgets('updates cache limit, clears cache, switches credential mode, and updates theme', (
      tester,
    ) async {
      _setTvViewport(tester);
      final backend = FakePyxisBackend(platform: 'android');
      final app = PyxisAppController(backend);
      final sources = TvSourcesController(
        initialRemoteProfiles: const [
          TvRemoteProfile(
            id: 'r1',
            label: 'Home SFTP',
            protocol: TvRemoteProtocol.sftp,
            host: 'nas.local',
            username: 'ro',
            remotePath: '/vault',
            credentialMode: TvCredentialMode.savedKeystore,
          ),
        ],
        initialCacheLimit: TvCacheLimit.mb512,
        initialCachedCiphertextBytes: 128 * 1024 * 1024,
      );
      addTearDown(() async {
        sources.dispose();
        app.dispose();
        await backend.shutdown();
      });

      var backed = false;
      await tester.pumpWidget(
        _wrapTv(
          TvSettingsScreen(
            app: app,
            sources: sources,
            onBack: () => backed = true,
          ),
          app: app,
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('TV Settings'), findsOneWidget);
      expect(find.text('Cached ciphertext: 128 MB'), findsOneWidget);

      // Change cache limit to 256 MiB.
      await tester.tap(find.text('256 MiB'));
      await tester.pumpAndSettle();
      expect(sources.cacheLimit, TvCacheLimit.mb256);

      // Clear cached ciphertext.
      await tester.tap(find.text('Delete cached ciphertext'));
      await tester.pumpAndSettle();
      expect(sources.cachedCiphertextBytes, 0);
      expect(find.text('Cached ciphertext: 0 B'), findsOneWidget);

      // Switch credential mode from Saved to Ask every time.
      await tester.tap(find.text('Switch to Ask every time'));
      await tester.pumpAndSettle();
      expect(
        sources.remoteProfiles.single.credentialMode,
        TvCredentialMode.askEveryTime,
      );
      expect(find.text('Switch to Save on TV'), findsOneWidget);

      // Change auto-lock idle timeout to 5 min.
      await _scrollTo(tester, '5 min');
      await tester.tap(find.text('5 min'));
      await tester.pumpAndSettle();
      expect(app.settings.autoLockMinutes, 5);

      // Lock also while something plays: only this changes.
      final keeps = app.settings.playbackKeepsUnlocked;
      final other = find.byKey(ValueKey('tv_playback_lock_${!keeps}'));
      await tester.ensureVisible(other);
      await tester.pumpAndSettle();
      await tester.tap(other);
      await tester.pumpAndSettle();
      expect(app.settings.playbackKeepsUnlocked, !keeps);
      expect(app.settings.autoLockMinutes, 5);

      // Change dark surface & accent preset.
      await _scrollTo(tester, 'AMOLED Pure Black');
      await tester.tap(find.text('AMOLED Pure Black'));
      await tester.pumpAndSettle();
      expect(app.darkSurface, PyxisDarkSurface.amoled);

      await _scrollTo(tester, 'Emerald');
      await tester.tap(find.text('Emerald'));
      await tester.pumpAndSettle();
      expect(app.accentPreset, PyxisAccentPreset.emerald);

      await tester.tap(find.text('Back'));
      await tester.pump();
      expect(backed, isTrue);
    });
  });
}
