import 'dart:io';
import 'dart:math' as math;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/kdf_text.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/auth_screens.dart';
import 'package:pyxis/main.dart';
import 'package:pyxis/media/video_controller.dart';

import 'fake_backend.dart';

double _relativeLuminance(Color c) {
  double linear(double channel) => channel <= 0.03928
      ? channel / 12.92
      : math.pow((channel + 0.055) / 1.055, 2.4).toDouble();
  return 0.2126 * linear(c.r) + 0.7152 * linear(c.g) + 0.0722 * linear(c.b);
}

double _contrastRatio(Color a, Color b) {
  final l1 = _relativeLuminance(a);
  final l2 = _relativeLuminance(b);
  final hi = math.max(l1, l2);
  final lo = math.min(l1, l2);
  return (hi + 0.05) / (lo + 0.05);
}

void main() {
  group('WCAG contrast invariants (ported from contrast.test.mjs)', () {
    test('PyxisColors meets WCAG AA/AAA contrast requirements', () {
      expect(_contrastRatio(PyxisColors.text, PyxisColors.bg), greaterThanOrEqualTo(7.0));
      expect(_contrastRatio(PyxisColors.text, PyxisColors.panel), greaterThanOrEqualTo(7.0));
      expect(_contrastRatio(PyxisColors.text, PyxisColors.panel2), greaterThanOrEqualTo(7.0));
      expect(_contrastRatio(PyxisColors.muted, PyxisColors.bg), greaterThanOrEqualTo(4.5));
      expect(_contrastRatio(PyxisColors.muted, PyxisColors.panel), greaterThanOrEqualTo(4.5));
      expect(_contrastRatio(PyxisColors.onAccent, PyxisColors.accent), greaterThanOrEqualTo(7.0));
      expect(_contrastRatio(PyxisColors.danger, PyxisColors.bg), greaterThanOrEqualTo(4.5));
      expect(_contrastRatio(PyxisColors.warning, PyxisColors.bg), greaterThanOrEqualTo(4.5));
    });
  });

  group('Rust <-> Dart contract & LAWS.md invariants', () {
    test('every Problem code in pyxis-core/src/problem.rs is recognized by kPyxisErrorCodes', () {
      final problemRs = File('../crates/pyxis-core/src/problem.rs').readAsStringSync();
      final matches = RegExp(r'Problem::\w+\s*=>\s*"([a-z0-9-]+)"').allMatches(problemRs);
      expect(matches, isNotEmpty);
      for (final m in matches) {
        final code = m.group(1)!;
        expect(
          kPyxisErrorCodes.contains(code),
          isTrue,
          reason: 'Problem code "$code" missing from kPyxisErrorCodes',
        );
      }
    });

    test('FFI Dart surface never exposes VaultKey or raw key material', () {
      final apiDart = File('lib/bridge/api.dart').readAsStringSync();
      final dtoDart = File('lib/bridge/dto.dart').readAsStringSync();
      expect(apiDart.contains('VaultKey'), isFalse);
      expect(dtoDart.contains('VaultKey'), isFalse);
      expect(dtoDart.contains('masterKey'), isFalse);
    });

    test('production Dart code never writes plaintext temporary files', () {
      final libDir = Directory('lib');
      for (final entity in libDir.listSync(recursive: true)) {
        if (entity is! File || !entity.path.endsWith('.dart')) continue;
        if (entity.path.contains('${Platform.pathSeparator}bridge${Platform.pathSeparator}')) {
          continue;
        }
        final src = entity.readAsStringSync();
        expect(
          src.contains('writeAsBytes'),
          isFalse,
          reason: '${entity.path} must not write files from Dart',
        );
        expect(
          src.contains('systemTemp'),
          isFalse,
          reason: '${entity.path} must not create temp files from Dart',
        );
      }
    });

    test('archive dialogs clear password controllers on submit and dispose, with delete off by default', () {
      final dialogs = File('lib/features/browser/archive_dialogs.dart').readAsStringSync();
      expect(dialogs, contains('_passCtrl.clear()'));
      expect(dialogs, contains('_confirmCtrl.clear()'));
      expect(dialogs, contains('bool _deleteOriginals = false;'));
      expect(dialogs, contains('bool _deleteArchive = false;'));
      expect(dialogs, contains('not encrypt filenames'));
    });

    test('PDF viewer clears password controllers, never writes clipboard/URLs, and wipes page cache on lock', () {
      final viewer = File('lib/features/viewer/pdf_viewer.dart').readAsStringSync();
      expect(viewer, contains('_passCtrl.clear()'));
      expect(viewer, contains('_cache.clear()'));
      expect(viewer, contains('bytes.fillRange(0, bytes.length, 0)'));
      expect(viewer.contains('Clipboard.setData'), isFalse);
      expect(viewer.contains('launchUrl'), isFalse);
      expect(viewer.contains('writeAsBytes'), isFalse);
    });
  });

  group('Android hardening invariants (replacing apply-android-patches.sh)', () {
    test('MainActivity extends FlutterFragmentActivity and sets FLAG_SECURE before super.onCreate', () {
      final mainActivity = File(
        'android/app/src/main/kotlin/dev/pyxis/app/MainActivity.kt',
      ).readAsStringSync();
      expect(mainActivity, contains('class MainActivity : FlutterFragmentActivity()'));
      expect(mainActivity, contains('WindowManager.LayoutParams.FLAG_SECURE'));
      final flagPos = mainActivity.indexOf('FLAG_SECURE');
      final superPos = mainActivity.indexOf('super.onCreate');
      expect(flagPos, lessThan(superPos));
      expect(mainActivity, contains('SharedInbox.accept'));
    });

    test('AndroidManifest enforces allowBackup=false, zero INTERNET, no cleartext, USE_BIOMETRIC, share filters', () {
      final manifest = File('android/app/src/main/AndroidManifest.xml').readAsStringSync();
      expect(manifest, contains('android:allowBackup="false"'));
      expect(manifest, contains('android:fullBackupContent="@xml/backup_rules"'));
      expect(manifest, contains('android:dataExtractionRules="@xml/data_extraction_rules"'));
      expect(manifest, contains('android:usesCleartextTraffic="false"'));
      expect(manifest, contains('android.permission.USE_BIOMETRIC'));
      expect(manifest, contains('android.permission.USE_FINGERPRINT'));
      expect(manifest, contains('tools:node="remove"'));
      expect(manifest, contains('android.intent.action.SEND'));
      expect(manifest, contains('android.intent.action.SEND_MULTIPLE'));
      expect(manifest.contains('android.permission.INTERNET'), isFalse);

      final playStore = File('android/app/src/playstore/AndroidManifest.xml').readAsStringSync();
      expect(playStore, contains('MANAGE_EXTERNAL_STORAGE'));
      expect(playStore, contains('tools:node="remove"'));
    });

    test('QuickUnlockPlugin enforces hardware-backed CryptoObject biometric auth and wipes secrets', () {
      final plugin = File(
        'android/app/src/main/kotlin/dev/pyxis/app/QuickUnlockPlugin.kt',
      ).readAsStringSync();
      expect(plugin, contains('BIOMETRIC_STRONG'));
      expect(plugin, contains('setUserAuthenticationRequired(true)'));
      expect(plugin, contains('setInvalidatedByBiometricEnrollment(true)'));
      expect(plugin, contains('setUnlockedDeviceRequired(true)'));
      expect(plugin, contains('BiometricPrompt.CryptoObject(cipher)'));
      expect(plugin, contains('Arrays.fill(secret, 0)'));
    });

    test('PyxisVideoController hardens libmpv (no disk cache, narrow protocols, demuxer pinning)', () {
      final videoCtrl = File('lib/media/video_controller.dart').readAsStringSync();
      expect(videoCtrl, contains("protocolWhitelist: ['http', 'tcp']"));
      expect(videoCtrl, contains("'cache-on-disk': 'no'"));
      expect(videoCtrl, contains("'save-position-on-quit': 'no'"));
      expect(videoCtrl, contains("'load-unsafe-playlists': 'no'"));
      expect(videoCtrl, contains("'sub-auto': 'no'"));
      expect(videoCtrl, contains("'audio-file-auto': 'no'"));
      expect(videoCtrl, contains("'demuxer-lavf-o': 'protocol_whitelist=[http,tcp]'"));
      expect(videoCtrl, contains("'demuxer-max-bytes': '33554432'"));
      expect(videoCtrl, contains("'demuxer-max-back-bytes': '16777216'"));
      expect(videoCtrl, contains("'file-local-options/demuxer-lavf-format'"));
      expect(videoCtrl.contains("'demuxer-lavf-format', ''"), isFalse);
      expect(videoCtrl, contains('_initFuture'));
      expect(videoCtrl, contains('_opChain'));
      expect(videoCtrl, contains('_opGen'));
      expect(videoCtrl, contains('await p.add(Media(uri))'));
      expect(videoCtrl.contains('.open(Media('), isFalse);

      expect(PyxisVideoController.demuxerFormatForName('clip.avi'), equals('avi'));
      expect(PyxisVideoController.demuxerFormatForName('RETRO.AVI'), equals('avi'));
      expect(PyxisVideoController.demuxerFormatForName('clip.mp4'), isNull);
      expect(PyxisVideoController.demuxerFormatForName('clip.mkv'), isNull);
      expect(PyxisVideoController.demuxerFormatForName(null), isNull);

      expect(
        PyxisVideoController.isTransientDecoderError('Could not open codec.'),
        isTrue,
      );
      expect(
        PyxisVideoController.isTransientDecoderError('Failed to recognize file format.'),
        isFalse,
      );
    });

    test('Android release R8/ProGuard keeps Rust JNI host classes and methods', () {
      final bridge = File(
        'android/app/src/main/kotlin/dev/pyxis/app/PyxisBridge.kt',
      ).readAsStringSync();
      expect(bridge, contains('@Keep'));
      expect(bridge, contains('class PyxisAndroidHost'));
      expect(bridge, contains('fun callPlugin'));
      expect(bridge, contains('fun callQuick'));
      expect(bridge, contains('fun openContentFd'));

      final proguard = File('android/app/proguard-rules.pro').readAsStringSync();
      expect(proguard, contains('-keep class dev.pyxis.app.PyxisBridge'));
      expect(proguard, contains('-keep class dev.pyxis.app.PyxisAndroidHost'));

      final gradle = File('android/app/build.gradle.kts').readAsStringSync();
      expect(gradle, contains('proguard-rules.pro'));
    });

    test('Android lifecycle background-lock fires on pause, never on picker return (paused -> hidden)', () {
      // Entering background on Android: resumed -> inactive -> hidden -> paused.
      expect(
        shouldTriggerBackgroundLock(
          previous: AppLifecycleState.resumed,
          next: AppLifecycleState.inactive,
          isAndroid: true,
        ),
        isFalse,
      );
      expect(
        shouldTriggerBackgroundLock(
          previous: AppLifecycleState.inactive,
          next: AppLifecycleState.hidden,
          isAndroid: true,
        ),
        isFalse,
      );
      expect(
        shouldTriggerBackgroundLock(
          previous: AppLifecycleState.hidden,
          next: AppLifecycleState.paused,
          isAndroid: true,
        ),
        isTrue,
      );
      // Returning from file picker on Android: paused -> hidden -> inactive -> resumed.
      expect(
        shouldTriggerBackgroundLock(
          previous: AppLifecycleState.paused,
          next: AppLifecycleState.hidden,
          isAndroid: true,
        ),
        isFalse,
      );
      // Desktop minimize fires on inactive -> hidden, not on restore (paused -> hidden).
      expect(
        shouldTriggerBackgroundLock(
          previous: AppLifecycleState.inactive,
          next: AppLifecycleState.hidden,
          isAndroid: false,
        ),
        isTrue,
      );
      expect(
        shouldTriggerBackgroundLock(
          previous: AppLifecycleState.paused,
          next: AppLifecycleState.hidden,
          isAndroid: false,
        ),
        isFalse,
      );
    });
  });

  group('Keytext, wipe, plain delete, and Android QuickUnlock UI', () {
    test('rekeySizeHint, describeRekey, wipeQuestion, and describeAdd match Pyxis specs', () {
      final shortHint = rekeySizeHint(
        FfiVaultSize(
          bytes: BigInt.from(100 * 1024 * 1024),
          files: BigInt.from(12),
          freeBytes: BigInt.from(10 * 1024 * 1024),
        ),
      );
      expect(shortHint.short, isTrue);
      expect(shortHint.text, contains('not enough'));

      final cancelled = describeRekey(
        FfiRekeyResult(reencrypted: BigInt.zero, cancelled: true, locked: false),
        afterPasswordChange: true,
      );
      expect(cancelled, contains('Your password WAS changed'));

      final q = wipeQuestion(
        FfiPendingView(
          token: 't1',
          files: BigInt.from(3),
          bytes: BigInt.from(4096),
          mode: 'wipe',
        ),
      );
      expect(q, contains('3 files'));
      expect(q, contains('overwrite and delete all 3'));

      final desc = describeAdd(
        FfiAddResult(
          added: BigInt.from(2),
          errors: const [],
          cancelled: false,
          wipe: FfiWipeReport(
            wiped: BigInt.from(1),
            kept: BigInt.from(1),
            reasons: const ['a.jpg: changed'],
            notes: const [],
            foldersRemoved: BigInt.from(1),
          ),
          pending: null,
          pendingGrow: null,
          deleted: null,
          problems: const [],
          needsGrowth: false,
        ),
      );
      expect(desc, contains('Added 2 files.'));
      expect(desc, contains('Deleted 1 original (best-effort wipe); kept 1'));
      expect(desc, contains('Removed 1 empty folder.'));
    });

    testWidgets('UnlockScreen shows QuickUnlock biometric button and turned-off notice on Android', (
      tester,
    ) async {
      final backend = FakePyxisBackend(
        platform: 'android',
        quickUnlockSupported: true,
      );
      backend.fakeQuickStatus = const FfiQuickStatus(
        enabled: true,
        allowed: true,
        autoPrompt: false,
        reason: null,
        message: 'Quick unlock ready (4 left before password).',
        policy: null,
        preset: 'balanced',
        keyLevel: 'StrongBox',
        turnedOff: null,
      );
      final app = PyxisAppController(backend);
      await app.mobileChooseVault(name: 'Photos', create: false);

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ListenableBuilder(
            listenable: app,
            builder: (_, _) => app.screen == AppScreen.unlock
                ? UnlockScreen(controller: app)
                : const Scaffold(body: Text('BIOMETRIC_UNLOCKED')),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Quick unlock with biometrics'), findsOneWidget);
      expect(find.textContaining('Quick unlock ready'), findsOneWidget);

      await tester.tap(find.text('Quick unlock with biometrics'));
      await tester.pumpAndSettle();
      expect(find.text('BIOMETRIC_UNLOCKED'), findsOneWidget);

      app.dispose();
    });
  });
}
