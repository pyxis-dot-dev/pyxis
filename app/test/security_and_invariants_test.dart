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

/// Strips `/* ... */` block/KDoc comments and `// ...` line comments so source
/// security invariants inspect real executable code, never documentation text.
String _stripCodeComments(String src) {
  final noBlock = src.replaceAll(RegExp(r'/\*[\s\S]*?\*/'), '');
  return noBlock.replaceAll(RegExp(r'//[^\n]*'), '');
}

/// The arguments of a call, from just after its opening bracket at [start].
String _argumentsAt(String code, int start) {
  var depth = 1;
  var i = start;
  for (; i < code.length && depth > 0; i++) {
    final c = code[i];
    if (c == '(') depth++;
    if (c == ')') depth--;
  }
  return code.substring(start, i);
}

String _stripXmlComments(String xml) {
  return xml.replaceAll(RegExp(r'<!--[\s\S]*?-->'), '');
}

void _expectPaletteContrast(PyxisPalette p, String label) {
  expect(
    _contrastRatio(p.text, p.bg),
    greaterThanOrEqualTo(7.0),
    reason: '$label text on bg',
  );
  expect(
    _contrastRatio(p.text, p.panel),
    greaterThanOrEqualTo(7.0),
    reason: '$label text on panel',
  );
  expect(
    _contrastRatio(p.muted, p.bg),
    greaterThanOrEqualTo(4.5),
    reason: '$label muted on bg',
  );
  expect(
    _contrastRatio(p.onAccent, p.accent),
    greaterThanOrEqualTo(7.0),
    reason: '$label onAccent on accent',
  );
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

      // Verify every surface palette and accent preset meets WCAG AA/AAA.
      for (final surface in PyxisDarkSurface.values) {
        for (final accent in PyxisAccentPreset.values) {
          final p = PyxisPalette.from(
            brightness: Brightness.dark,
            darkSurface: surface,
            accent: accent,
          );
          _expectPaletteContrast(p, '$surface/$accent');
        }
      }
      for (final surface in PyxisLightSurface.values) {
        for (final accent in PyxisAccentPreset.values) {
          final p = PyxisPalette.from(
            brightness: Brightness.light,
            lightSurface: surface,
            accent: accent,
          );
          _expectPaletteContrast(p, '$surface/$accent');
        }
      }
      // Custom hex accents pick the best onAccent automatically.
      for (final hex in ['#60A5FA', '#FFFFFF', '#000000', '#7C3AED', '#FACC15']) {
        final accent = PyxisPalette.colorFromHex(hex)!;
        final onAccent = PyxisPalette.bestOnAccent(accent);
        expect(
          _contrastRatio(onAccent, accent),
          greaterThanOrEqualTo(4.5),
          reason: 'custom accent $hex onAccent',
        );
      }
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
      const forbidden = ['VaultKey', 'masterKey', 'vaultKey', 'secretKey', 'rawKey'];
      for (final path in [
        'lib/bridge/api.dart',
        'lib/bridge/dto.dart',
        'lib/bridge/frb_generated.dart',
      ]) {
        final src = File(path).readAsStringSync();
        for (final sym in forbidden) {
          expect(
            src.contains(sym),
            isFalse,
            reason: '$path must never expose "$sym"',
          );
        }
      }
    });

    test('production Dart code never writes plaintext temporary files', () {
      const forbiddenApis = [
        'writeAsBytes',
        'writeAsString',
        'writeAsBytesSync',
        'writeAsStringSync',
        'openWrite',
        'systemTemp',
        'createTemp',
        'getTemporaryDirectory',
        'RandomAccessFile',
        '.open(Media(',
      ];
      final libDir = Directory('lib');
      for (final entity in libDir.listSync(recursive: true)) {
        if (entity is! File || !entity.path.endsWith('.dart')) continue;
        final normalized = entity.path.replaceAll('\\', '/');
        if (normalized.contains('/bridge/')) {
          continue;
        }
        final src = _stripCodeComments(entity.readAsStringSync());
        // F7 / LAW-00.4: pyxis_os_import.dart copies raw vault ciphertext
        // (vault.pxh / vault.pxc) into the exposed vault directory using
        // RandomAccessFile for chunked streaming and fsync (flush()). It still
        // must never use temp directories or string/convenience write APIs,
        // and must never import vault decryption/media code.
        final isCiphertextImporter =
            normalized.endsWith('lib/platform/pyxis_os_import.dart');
        for (final api in forbiddenApis) {
          if (isCiphertextImporter && api == 'RandomAccessFile') continue;
          expect(
            src.contains(api),
            isFalse,
            reason: '${entity.path} must not call $api from Dart',
          );
        }
        if (isCiphertextImporter) {
          expect(src.contains("vault.pxh"), isTrue);
          expect(src.contains("vault.pxc"), isTrue);
          expect(src.contains('package:pyxis/bridge/'), isFalse);
          expect(src.contains('package:pyxis/media/'), isFalse);
          expect(src.contains('package:pyxis/core/backend.dart'), isFalse);
        }
      }
    });

    test('PDF viewer never writes clipboard or launches external URLs', () {
      final viewer = _stripCodeComments(
        File('lib/features/viewer/pdf_viewer.dart').readAsStringSync(),
      );
      expect(viewer.contains('Clipboard.setData'), isFalse);
      expect(viewer.contains('launchUrl'), isFalse);
      expect(viewer.contains('launchUrlString'), isFalse);
    });

    test('Text editor and Markdown preview stay strictly offline', () {
      for (final path in [
        'lib/features/viewer/text_editor_screen.dart',
        'lib/features/viewer/markdown_preview.dart',
      ]) {
        final src = _stripCodeComments(File(path).readAsStringSync());
        expect(src.contains('launchUrl'), isFalse, reason: path);
        expect(src.contains('launchUrlString'), isFalse, reason: path);
        expect(src.contains('Image.network'), isFalse, reason: path);
        expect(src.contains('HttpClient'), isFalse, reason: path);
      }
    });

    test('Dart code never opens a network connection (Vault Law 19)', () {
      // The TV app's clients are in Rust, behind the `remote-direct` feature.
      // The one socket is pyxisOS' own daemon, over a Unix socket.
      const network = [
        'HttpClient',
        'HttpServer',
        'WebSocket',
        'RawSocket',
        'RawDatagramSocket',
        'SecureSocket',
        'ServerSocket',
        'Socket.connect',
        'NetworkImage',
        'Image.network',
        'SvgPicture.network',
        'package:http/',
        'package:dio/',
      ];
      for (final entity in Directory('lib').listSync(recursive: true)) {
        if (entity is! File || !entity.path.endsWith('.dart')) continue;
        final path = entity.path.replaceAll('\\', '/');
        final src = _stripCodeComments(entity.readAsStringSync());
        for (final name in network) {
          if (path == 'lib/platform/pyxis_os.dart' &&
              name == 'Socket.connect') {
            expect(
              src,
              contains('InternetAddressType.unix'),
              reason: '$path may only use a Unix socket',
            );
            continue;
          }
          expect(src.contains(name), isFalse, reason: '$path uses $name');
        }
      }
    });

    test('No text field lets the keyboard learn what is typed', () {
      final field = RegExp(r'\bTextField\(|\bTextFormField\(');
      var fields = 0;
      for (final file in Directory('lib')
          .listSync(recursive: true)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'))) {
        final code = _stripCodeComments(file.readAsStringSync());
        for (final m in field.allMatches(code)) {
          fields++;
          final args = _argumentsAt(code, m.end);
          expect(
            args,
            contains('enableIMEPersonalizedLearning: false'),
            reason: '${file.path}: a text field without it',
          );
          // The TV's own field is told by whoever uses it.
          if (args.contains('obscureText:') &&
              !args.contains('obscureText: widget.obscureText')) {
            expect(args, contains('enableSuggestions: false'), reason: file.path);
            expect(args, contains('autocorrect: false'), reason: file.path);
          }
        }
      }
      expect(fields, greaterThan(40), reason: 'the search still finds them');
    });

    test('UI widgets resolve colors via PyxisPalette.of(context) instead of hardcoded PyxisColors', () {
      final libDir = Directory('lib');
      for (final entity in libDir.listSync(recursive: true)) {
        if (entity is! File || !entity.path.endsWith('.dart')) continue;
        final normalized = entity.path.replaceAll('\\', '/');
        if (normalized.endsWith('lib/core/theme.dart')) continue;
        final src = _stripCodeComments(entity.readAsStringSync());
        expect(
          src.contains('PyxisColors.'),
          isFalse,
          reason:
              '${entity.path} must use PyxisPalette.of(context) so AMOLED and accent presets apply everywhere',
        );
      }
    });
  });

  group('Android & native hardening invariants', () {
    test('MainActivity extends FlutterFragmentActivity and sets FLAG_SECURE before super.onCreate', () {
      final mainActivity = _stripCodeComments(
        File('android/app/src/main/kotlin/dev/pyxis/app/MainActivity.kt').readAsStringSync(),
      );
      expect(mainActivity, contains('class MainActivity : FlutterFragmentActivity()'));

      final onCreateMatch = RegExp(
        r'override\s+fun\s+onCreate\s*\([^)]*\)\s*\{([\s\S]*?)^\s*\}',
        multiLine: true,
      ).firstMatch(mainActivity);
      expect(onCreateMatch, isNotNull, reason: 'onCreate method not found');
      final onCreateBody = onCreateMatch!.group(1)!;

      final setFlagsMatch = RegExp(
        r'window\.setFlags\(\s*WindowManager\.LayoutParams\.FLAG_SECURE\s*,\s*WindowManager\.LayoutParams\.FLAG_SECURE\s*,?\s*\)',
      ).firstMatch(onCreateBody);
      expect(
        setFlagsMatch,
        isNotNull,
        reason: 'onCreate must call window.setFlags(FLAG_SECURE, FLAG_SECURE)',
      );
      final superPos = onCreateBody.indexOf('super.onCreate');
      expect(superPos, greaterThan(0));
      expect(setFlagsMatch!.start, lessThan(superPos));

      expect(onCreateBody, contains('if (savedInstanceState == null)'));
      expect(onCreateBody, contains('SharedInbox.accept'));
      expect(mainActivity, contains('override fun onNewIntent'));
    });

    test('AndroidManifest, Play Store manifest, and backup XML rules enforce offline & no-backup', () {
      final manifest = _stripXmlComments(
        File('android/app/src/main/AndroidManifest.xml').readAsStringSync(),
      );
      expect(manifest, contains('android:allowBackup="false"'));
      expect(manifest, contains('android:fullBackupContent="@xml/backup_rules"'));
      expect(manifest, contains('android:dataExtractionRules="@xml/data_extraction_rules"'));
      expect(manifest, contains('android:usesCleartextTraffic="false"'));
      expect(manifest, contains('android:launchMode="singleTask"'));
      expect(manifest, contains('android.permission.USE_BIOMETRIC'));
      expect(
        RegExp(
          r'<uses-permission[^>]*android:name="android\.permission\.USE_FINGERPRINT"[^>]*tools:node="remove"[^>]*/?>',
        ).hasMatch(manifest),
        isTrue,
        reason: 'USE_FINGERPRINT must carry tools:node="remove" on the same tag',
      );
      // Only the phone app is in the share menu: the TV app can't add files.
      final phone = _stripXmlComments(
        File('android/app/src/phone/AndroidManifest.xml').readAsStringSync(),
      );
      expect(phone, contains('android.intent.action.SEND"'));
      expect(phone, contains('android.intent.action.SEND_MULTIPLE"'));
      expect(phone, isNot(contains('uses-permission')));
      expect(manifest, isNot(contains('android.intent.action.SEND')));
      expect(manifest.contains('android.permission.INTERNET'), isFalse);

      final playStore = _stripXmlComments(
        File('android/app/src/playstore/AndroidManifest.xml').readAsStringSync(),
      );
      for (final perm in [
        'MANAGE_EXTERNAL_STORAGE',
        'READ_EXTERNAL_STORAGE',
        'WRITE_EXTERNAL_STORAGE',
      ]) {
        expect(
          RegExp(
            '<uses-permission[^>]*android:name="android\\.permission\\.$perm"[^>]*tools:node="remove"[^>]*/?>',
          ).hasMatch(playStore),
          isTrue,
          reason: 'Play Store manifest must remove $perm on the same tag',
        );
      }

      const domains = ['root', 'file', 'database', 'sharedpref', 'external'];
      final backupRules = _stripXmlComments(
        File('android/app/src/main/res/xml/backup_rules.xml').readAsStringSync(),
      );
      for (final d in domains) {
        expect(backupRules, contains('<exclude domain="$d" path="." />'));
      }

      final extractionRules = _stripXmlComments(
        File('android/app/src/main/res/xml/data_extraction_rules.xml').readAsStringSync(),
      );
      for (final section in ['cloud-backup', 'device-transfer']) {
        final match = RegExp('<$section>([\\s\\S]*?)</$section>').firstMatch(extractionRules);
        expect(match, isNotNull, reason: 'Missing <$section> in data_extraction_rules.xml');
        for (final d in domains) {
          expect(match!.group(1)!, contains('<exclude domain="$d" path="." />'));
        }
      }
    });

    test('QuickUnlockPlugin, PyxisBridge, and PyxisPlugin enforce hardware-backed crypto & content-URI safety', () {
      final plugin = _stripCodeComments(
        File('android/app/src/main/kotlin/dev/pyxis/app/QuickUnlockPlugin.kt').readAsStringSync(),
      );
      expect(plugin, contains('BIOMETRIC_STRONG'));
      expect(plugin, contains('setRandomizedEncryptionRequired(true)'));
      expect(plugin, contains('setUserAuthenticationRequired(true)'));
      expect(plugin, contains('setInvalidatedByBiometricEnrollment(true)'));
      expect(plugin, contains('setUnlockedDeviceRequired(true)'));
      expect(plugin, contains('setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)'));
      expect(plugin, contains('setUserAuthenticationValidityDurationSeconds(-1)'));
      expect(plugin, contains('if (level != "strongbox" && level != "tee")'));
      expect(plugin, contains('BiometricPrompt.CryptoObject(cipher)'));
      expect(plugin, contains('Arrays.fill(secret, 0)'));

      final bridge = _stripCodeComments(
        File('android/app/src/main/kotlin/dev/pyxis/app/PyxisBridge.kt').readAsStringSync(),
      );
      expect(bridge, contains('if (mode != "r" && mode != "wt") return -1'));
      expect(bridge, contains('if (uri.scheme != ContentResolver.SCHEME_CONTENT) return -1'));

      final pyxisPlugin = _stripCodeComments(
        File('android/app/src/main/kotlin/dev/pyxis/app/PyxisPlugin.kt').readAsStringSync(),
      );
      expect(pyxisPlugin, contains('if (uri.scheme != ContentResolver.SCHEME_CONTENT) continue'));
      expect(pyxisPlugin, contains('authority.substringAfterLast(\'@\').startsWith(ownPackage)'));
    });

    test('PyxisVideoController hardens libmpv (no disk cache, narrow protocols, demuxer pinning)', () {
      final videoCtrl = _stripCodeComments(
        File('lib/media/video_controller.dart').readAsStringSync(),
      );
      expect(videoCtrl, contains("protocolWhitelist: ['none']"));
      expect(videoCtrl, contains("'cache-on-disk': 'no'"));
      expect(videoCtrl, contains("'save-position-on-quit': 'no'"));
      expect(videoCtrl, contains("'write-filename-in-watch-later-config': 'no'"));
      expect(videoCtrl, contains("'gpu-shader-cache': 'no'"));
      expect(videoCtrl, contains("'ytdl': 'no'"));
      expect(videoCtrl, contains("'load-scripts': 'no'"));
      expect(videoCtrl, contains("'load-unsafe-playlists': 'no'"));
      expect(videoCtrl, contains("'access-references': 'no'"));
      expect(videoCtrl, contains("'sub-auto': 'no'"));
      expect(videoCtrl, contains("'audio-file-auto': 'no'"));
      expect(videoCtrl, contains("'demuxer-lavf-o': 'protocol_whitelist=none'"));
      expect(videoCtrl, contains("'demuxer-max-bytes': '33554432'"));
      expect(videoCtrl, contains("'demuxer-max-back-bytes': '16777216'"));
      expect(videoCtrl, contains("'file-local-options/demuxer-lavf-format'"));
      expect(videoCtrl.contains("'demuxer-lavf-format', ''"), isFalse);
      expect(videoCtrl, contains('await p.add(Media(uri))'));
      expect(videoCtrl.contains('.open(Media('), isFalse);
      // Track pickers only switch embedded tracks; loading an external audio
      // or subtitle file (`.uri` / `.data`) would let media_kit fetch or stage
      // it outside the in-memory stream.
      expect(videoCtrl.contains('AudioTrack.uri('), isFalse);
      expect(videoCtrl.contains('SubtitleTrack.uri('), isFalse);
      expect(videoCtrl.contains('SubtitleTrack.data('), isFalse);
    });

    test('BackgroundVideoThumbnailer hardens libmpv (no disk cache, narrow protocols, demuxer pinning, muted)', () {
      final bgThumb = _stripCodeComments(
        File('lib/media/background_video_thumbnailer.dart').readAsStringSync(),
      );
      expect(bgThumb, contains("protocolWhitelist: ['none']"));
      expect(bgThumb, contains("'cache-on-disk': 'no'"));
      expect(bgThumb, contains("'save-position-on-quit': 'no'"));
      expect(bgThumb, contains("'write-filename-in-watch-later-config': 'no'"));
      expect(bgThumb, contains("'gpu-shader-cache': 'no'"));
      expect(bgThumb, contains("'ytdl': 'no'"));
      expect(bgThumb, contains("'load-scripts': 'no'"));
      expect(bgThumb, contains("'load-unsafe-playlists': 'no'"));
      expect(bgThumb, contains("'access-references': 'no'"));
      expect(bgThumb, contains("'sub-auto': 'no'"));
      expect(bgThumb, contains("'audio-file-auto': 'no'"));
      expect(bgThumb, contains("'demuxer-lavf-o': 'protocol_whitelist=none'"));
      expect(bgThumb, contains("'ao': 'null'"));
      expect(bgThumb, contains("'aid': 'no'"));
      expect(bgThumb, contains("'sid': 'no'"));
      expect(bgThumb, contains("'hwdec': 'no'"));
      expect(bgThumb, contains("'demuxer-max-bytes': '16MiB'"));
      expect(bgThumb, contains("'demuxer-max-back-bytes': '0'"));
      expect(bgThumb, contains("'file-local-options/demuxer-lavf-format'"));
      expect(bgThumb.contains("'demuxer-lavf-format', ''"), isFalse);
      expect(bgThumb, contains('await player.add(Media(uri))'));
      expect(bgThumb.contains('.open(Media('), isFalse);
      expect(bgThumb, contains('bytes.fillRange(0, bytes.length, 0)'));
    });

    test('The app stays smooth while a video plays on Linux', () {
      // Without it mpv waits on the thread that draws the app. No test here
      // can play a video, so this only guards against losing the option.
      final videoCtrl = File(
        'lib/media/video_controller.dart',
      ).readAsStringSync();
      expect(
        videoCtrl,
        contains(RegExp(r"Platform\.isLinux\)[^}]*'video-timing-offset',\s*'0'")),
      );
    });

    test('Lock wipes the video player\'s in-RAM resume points', () {
      final session = _stripCodeComments(
        File('lib/media/media_session.dart').readAsStringSync(),
      );
      expect(session, contains('video.stopOnLock(forgetResumePoints: true)'));
    });

    test('PyxisAudioController loads tracks without media_kit temp playlist files', () {
      final audioCtrl = _stripCodeComments(
        File('lib/media/audio_controller.dart').readAsStringSync(),
      );
      expect(audioCtrl, contains('await player.stop()'));
      expect(audioCtrl, contains('await player.pause()'));
      expect(audioCtrl, contains('await player.add(Media(uri))'));
      expect(audioCtrl, contains('await player.jump(0)'));
      expect(audioCtrl, contains("'load-unsafe-playlists': 'no'"));
      expect(audioCtrl, contains("'access-references': 'no'"));
      expect(audioCtrl, contains("'demuxer-lavf-o': 'protocol_whitelist=none'"));
      expect(audioCtrl.contains('.open(Media('), isFalse);
    });

    test('media_kit, the video plugin and pyxis:// share one libmpv', () {
      // Two libmpv copies in one process abort in mpv's option code as soon
      // as the video plugin creates its render context (AppImage crash).
      final main = _stripCodeComments(File('lib/main.dart').readAsStringSync());
      expect(main, contains('MediaKit.ensureInitialized(libmpv: LibmpvLibrary.path)'));
      for (final path in [
        'lib/media/video_controller.dart',
        'lib/media/audio_controller.dart',
        'lib/media/background_video_thumbnailer.dart',
      ]) {
        final src = _stripCodeComments(File(path).readAsStringSync());
        expect(src, contains('LibmpvLibrary.streamCbAddRoAddress()'), reason: path);
        expect(src.contains('DynamicLibrary.open('), isFalse, reason: path);
      }
      final lib = _stripCodeComments(
        File('lib/media/libmpv_library.dart').readAsStringSync(),
      );
      // Linux: the copy already linked by libmedia_kit_video_plugin.so.
      expect(lib, contains("'dladdr'"));
      expect(lib, contains("'mpv_create'"));
      // Fallback order must match media_kit's own (libmpv.so first).
      expect(lib, contains("['libmpv.so', 'libmpv.so.2', 'libmpv.so.1']"));

      final cmake = File('linux/CMakeLists.txt').readAsStringSync();
      expect(cmake, contains('BUILD_WITH_INSTALL_RPATH TRUE'));
    });

    test('Android release R8/ProGuard keeps Rust JNI host classes and methods', () {
      final bridge = _stripCodeComments(
        File('android/app/src/main/kotlin/dev/pyxis/app/PyxisBridge.kt').readAsStringSync(),
      );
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

    test('Android and desktop lifecycle background-lock transitions behave safely', () {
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
      // Detached always locks on both Android and desktop.
      expect(
        shouldTriggerBackgroundLock(
          previous: AppLifecycleState.resumed,
          next: AppLifecycleState.detached,
          isAndroid: true,
        ),
        isTrue,
      );
      expect(
        shouldTriggerBackgroundLock(
          previous: AppLifecycleState.resumed,
          next: AppLifecycleState.detached,
          isAndroid: false,
        ),
        isTrue,
      );
      // Desktop minimize fires on resumed/inactive -> hidden, not on restore (paused -> hidden).
      expect(
        shouldTriggerBackgroundLock(
          previous: AppLifecycleState.resumed,
          next: AppLifecycleState.hidden,
          isAndroid: false,
        ),
        isTrue,
      );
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

  group('Android TV flavor & native hardening invariants', () {
    test('Phone main manifest remains offline while TV overlay enforces Leanback & hardening', () {
      final mainManifest = _stripXmlComments(
        File('android/app/src/main/AndroidManifest.xml').readAsStringSync(),
      );
      expect(mainManifest.contains('android.permission.INTERNET'), isFalse);

      final tvManifest = _stripXmlComments(
        File('android/app/src/tv/AndroidManifest.xml').readAsStringSync(),
      );
      expect(tvManifest, contains('android.permission.INTERNET'));
      expect(tvManifest, isNot(contains('android.intent.action.SEND')));
      expect(tvManifest, contains('android.intent.category.LEANBACK_LAUNCHER'));
      expect(tvManifest, contains('android:banner="@drawable/tv_banner"'));
      expect(
        RegExp(
          r'<uses-feature[^>]*android:name="android\.hardware\.touchscreen"[^>]*android:required="false"[^>]*/?>',
        ).hasMatch(tvManifest),
        isTrue,
        reason: 'TV manifest must mark touchscreen as required="false" on the same tag',
      );
      expect(
        RegExp(
          r'<uses-permission[^>]*android:name="android\.permission\.USE_BIOMETRIC"[^>]*tools:node="remove"[^>]*/?>',
        ).hasMatch(tvManifest),
        isTrue,
        reason: 'TV manifest must remove USE_BIOMETRIC on the same tag',
      );
      expect(tvManifest, contains('android:allowBackup="false"'));
      expect(tvManifest, contains('android:usesCleartextTraffic="false"'));

      final banner = _stripXmlComments(
        File('android/app/src/tv/res/drawable/tv_banner.xml').readAsStringSync(),
      );
      expect(banner, contains('android:width="320dp"'));
      expect(banner, contains('android:height="180dp"'));
    });

    test('Gradle defines isolated phone and tv flavors targeting arm64-v8a', () {
      final gradle = _stripCodeComments(
        File('android/app/build.gradle.kts').readAsStringSync(),
      );
      expect(gradle, contains('flavorDimensions += "formFactor"'));
      expect(gradle, contains('create("phone")'));
      expect(gradle, contains('applicationId = "dev.pyxis.app"'));
      expect(gradle, contains('create("tv")'));
      expect(gradle, contains('applicationId = "dev.pyxis.tv"'));
      expect(gradle, contains('abiFilters += listOf("arm64-v8a")'));
      expect(gradle, contains('src/playstore/AndroidManifest.xml'));
      expect(gradle, contains('src/phone/jniLibs'));
      expect(gradle, contains('src/tv/jniLibs'));
      expect(gradle, contains('features.add("remote-direct")'));
      expect(gradle, contains('features.add("android-tv")'));
    });

    test('RemoteCredsPlugin enforces hardware-backed AES-GCM, strict alias, and secret wiping', () {
      final plugin = _stripCodeComments(
        File('android/app/src/main/kotlin/dev/pyxis/app/RemoteCredsPlugin.kt').readAsStringSync(),
      );
      expect(plugin, contains('AES/GCM/NoPadding'));
      expect(plugin, contains('setRandomizedEncryptionRequired(true)'));
      expect(plugin, contains('setUnlockedDeviceRequired(true)'));
      expect(plugin, contains('^pyxis-remote-cred-[0-9a-f]{32}\$'));
      expect(plugin, contains('if (level != "strongbox" && level != "tee")'));
      expect(plugin, contains('GCMParameterSpec(128, iv)'));
      expect(plugin, contains('AEADBadTagException'));
      expect(plugin, contains('Arrays.fill(secret, 0)'));

      final bridge = _stripCodeComments(
        File('android/app/src/main/kotlin/dev/pyxis/app/PyxisBridge.kt').readAsStringSync(),
      );
      expect(bridge, contains('fun callRemoteCreds'));
    });

    test('UsbStoragePlugin handles media eject broadcasts and filters symlinks', () {
      final usb = _stripCodeComments(
        File('android/app/src/main/kotlin/dev/pyxis/app/UsbStoragePlugin.kt').readAsStringSync(),
      );
      expect(usb, contains('Intent.ACTION_MEDIA_EJECT'));
      expect(usb, contains('Intent.ACTION_MEDIA_UNMOUNTED'));
      expect(usb, contains('Intent.ACTION_MEDIA_BAD_REMOVAL'));
      expect(usb, contains('Files.isSymbolicLink'));
      expect(usb, contains('canonicalFile'));
      expect(usb, contains('isRemovable'));
    });

    test('android_channel.dart never passes credentials or secrets across the platform channel', () {
      final channel = _stripCodeComments(
        File('lib/platform/android_channel.dart').readAsStringSync(),
      );
      const forbidden = [
        'callRemoteCreds',
        'remoteCred',
        'password',
        'passphrase',
        'secret',
        'privateKey',
        'credential',
        'VaultKey',
      ];
      for (final sym in forbidden) {
        expect(
          channel.toLowerCase().contains(sym.toLowerCase()),
          isFalse,
          reason: 'android_channel.dart must never pass "$sym" over the MethodChannel',
        );
      }
      expect(channel, contains('isAndroidTv'));
      expect(channel, contains('listUsbVaults'));
      expect(channel, contains('listUsbKeyfiles'));
      expect(channel, contains('setOnUsbEjected'));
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
        turnedOff: 'Quick unlock was turned off because the device fingerprints changed.',
      );
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });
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

      expect(
        find.text('Quick unlock was turned off because the device fingerprints changed.'),
        findsOneWidget,
      );
      expect(find.text('Quick unlock with biometrics'), findsOneWidget);
      expect(find.textContaining('Quick unlock ready'), findsOneWidget);

      await tester.tap(find.text('Quick unlock with biometrics'));
      await tester.pumpAndSettle();
      expect(find.text('BIOMETRIC_UNLOCKED'), findsOneWidget);
    });
  });
}
