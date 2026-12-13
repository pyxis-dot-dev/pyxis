import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

/// True only in the pyxisOS kiosk build (`--dart-define=PYXIS_OS=true`, set
/// by scripts/build-image.sh). The desktop and Android apps never talk to
/// pyxis-sysd.
const bool kPyxisOs = bool.fromEnvironment('PYXIS_OS');

/// Test-only override so `flutter test` can exercise pyxisOS behavior without
/// recompiling with `--dart-define=PYXIS_OS=true`. Ignored in release builds
/// and never turns off [kPyxisOs] in a pyxisOS build.
@visibleForTesting
bool? debugOverridePyxisOs;

/// Effective pyxisOS flag: unconditionally `true` in pyxisOS builds
/// ([kPyxisOs]); in debug/test runs, respects [debugOverridePyxisOs].
bool get isPyxisOs => kPyxisOs || (kDebugMode && (debugOverridePyxisOs ?? false));

const String _sysdSocket = '/run/pyxis/sysd.sock';

/// The notice's background. Fixed (not themed) so scripts/verify-qemu.py can
/// find it in screendumps: keep both in step.
const Color kBootNoticeColor = Color(0xFFF5A524);

/// Whether this PC's firmware verified the pyxisOS boot chain (LAW-04.5).
class BootStatus {
  const BootStatus({required this.verified, required this.secureBoot});

  /// Anything that is not a clear "verified" from pyxis-sysd.
  const BootStatus.unknown() : verified = false, secureBoot = 'unknown';

  final bool verified;

  /// `enabled`, `disabled`, `setup_mode` or `unknown`.
  final String secureBoot;
}

/// Asks pyxis-sysd once per process. Fails closed: no answer, a malformed
/// answer or an error all mean "not verified".
Future<BootStatus> fetchBootStatus() =>
    _bootStatus ??= _askSysd().catchError((Object _) => const BootStatus.unknown());

Future<BootStatus>? _bootStatus;

Future<BootStatus> _askSysd() async {
  final reply = await sysdCall({'op': 'boot_status'});
  if (reply['result'] == 'boot_status') {
    final secureBoot = reply['secure_boot'];
    return BootStatus(
      verified: reply['verified'] == true && secureBoot == 'enabled',
      secureBoot: secureBoot is String ? secureBoot : 'unknown',
    );
  }
  return const BootStatus.unknown();
}

/// An error reply from pyxis-sysd (`code` is stable, `message` is fixed text
/// without secrets).
class SysdError implements Exception {
  const SysdError(this.code, this.message);

  final String code;
  final String message;

  @override
  String toString() => message;
}

/// Signature matching [sysdCall], injectable in tests.
typedef SysdCaller = Future<Map<String, dynamic>> Function(
  Map<String, Object?> request, {
  Duration timeout,
});

/// One request to pyxis-sysd, one reply. Throws [SysdError] on an error
/// reply and on anything malformed; a socket error propagates as is.
Future<Map<String, dynamic>> sysdCall(
  Map<String, Object?> request, {
  Duration timeout = const Duration(seconds: 5),
}) async {
  final socket = await Socket.connect(
    InternetAddress(_sysdSocket, type: InternetAddressType.unix),
    0,
    timeout: const Duration(seconds: 5),
  );
  try {
    socket.write('${jsonEncode(request)}\n');
    await socket.flush();
    final line = await utf8.decoder
        .bind(socket)
        .transform(const LineSplitter())
        .first
        .timeout(timeout);
    final reply = jsonDecode(line);
    if (reply is! Map<String, dynamic>) {
      throw const SysdError('invalid_reply', 'pyxisOS gave an invalid answer.');
    }
    if (reply['result'] == 'error') {
      final code = reply['code'];
      final message = reply['message'];
      throw SysdError(
        code is String ? code : 'unknown',
        message is String ? message : 'pyxisOS refused the request.',
      );
    }
    return reply;
  } finally {
    socket.destroy();
  }
}

/// Shown above every passphrase entry on pyxisOS when the firmware did not
/// verify the boot (LAW-04.5). Renders nothing elsewhere.
class BootTrustNotice extends StatefulWidget {
  const BootTrustNotice({super.key, this.bottomGap = 16});

  final double bottomGap;

  @override
  State<BootTrustNotice> createState() => _BootTrustNoticeState();
}

class _BootTrustNoticeState extends State<BootTrustNotice> {
  BootStatus? _status;

  @override
  void initState() {
    super.initState();
    if (!kPyxisOs) return;
    unawaited(
      fetchBootStatus().then((status) {
        if (mounted) setState(() => _status = status);
      }),
    );
  }

  @override
  Widget build(BuildContext context) {
    final status = _status;
    if (!kPyxisOs || status == null || status.verified) {
      return const SizedBox.shrink();
    }
    final reason = switch (status.secureBoot) {
      'disabled' => 'Secure Boot is turned off on this PC',
      'setup_mode' => 'Secure Boot on this PC is in setup mode',
      _ => 'pyxisOS could not ask this PC whether it checked the system',
    };
    const ink = Color(0xFF1A1300);
    return Padding(
      padding: EdgeInsets.only(bottom: widget.bottomGap),
      child: Container(
        width: double.infinity,
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: kBootNoticeColor,
          borderRadius: BorderRadius.circular(8),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'This PC did not verify pyxisOS',
              style: TextStyle(
                color: ink,
                fontWeight: FontWeight.w700,
                fontSize: 14,
              ),
            ),
            const SizedBox(height: 4),
            Text(
              '$reason, so nothing checked that this is the genuine pyxisOS. '
              'A stick that someone else had could be altered to record your '
              'password. Only unlock if you are sure this stick has not been '
              'out of your control.',
              style: const TextStyle(color: ink, fontSize: 13),
            ),
          ],
        ),
      ),
    );
  }
}
