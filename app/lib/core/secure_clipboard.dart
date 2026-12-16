import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Reads plain text from the OS clipboard (injectable for deterministic tests).
typedef ClipboardReader = Future<String?> Function();

/// Writes plain text to the OS clipboard (injectable for deterministic tests).
typedef ClipboardWriter = Future<void> Function(String text);

Future<String?> _defaultReadClipboard() async {
  try {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    return data?.text;
  } catch (_) {
    return null;
  }
}

Future<void> _defaultWriteClipboard(String text) async {
  try {
    await Clipboard.setData(ClipboardData(text: text));
  } catch (_) {}
}

/// Manages short-lived copies of sensitive text (Recovery Keys, private note
/// selections) with an automatic countdown clear (default 30 seconds) and
/// immediate wipe when the vault locks.
///
/// Before clearing, checks whether the OS clipboard still holds the exact
/// sensitive text Pyxis wrote, so unrelated content the user copied later is
/// never unexpectedly overwritten.
class SecureClipboardController extends ChangeNotifier {
  SecureClipboardController({
    ClipboardReader? reader,
    ClipboardWriter? writer,
  }) : _read = reader ?? _defaultReadClipboard,
       _write = writer ?? _defaultWriteClipboard;

  static const Duration defaultTtl = Duration(seconds: 30);

  final ClipboardReader _read;
  final ClipboardWriter _write;

  String? _sensitiveText;
  int? _remainingSeconds;
  Timer? _tickTimer;
  int _generation = 0;
  bool _disposed = false;

  /// Remaining seconds until auto-clear, or `null` when idle.
  int? get remainingSeconds => _remainingSeconds;

  bool get isActive => _remainingSeconds != null;

  Future<void> _clearIfMatching(String expected) async {
    try {
      final current = await _read();
      if (current == expected) {
        await _write('');
      }
    } catch (_) {
      // Best-effort clipboard wipe.
    }
  }

  /// Copies [text] to the OS clipboard and schedules an automatic wipe after [ttl].
  Future<void> copySensitive(
    String text, {
    Duration ttl = defaultTtl,
  }) async {
    if (_disposed) return;
    _tickTimer?.cancel();
    _tickTimer = null;
    final gen = ++_generation;

    if (text.isEmpty) {
      _sensitiveText = null;
      _remainingSeconds = null;
      notifyListeners();
      return;
    }

    // Track sensitive text before awaiting the OS clipboard write so a
    // concurrent clearNow() (e.g. Lock) or dispose() knows what to wipe.
    _sensitiveText = text;
    await _write(text);

    // If clearNow(), dispose(), or a newer copySensitive() ran while the write
    // was in flight, do not arm a timer; best-effort clear the clipboard if
    // our just-written text landed after the clear ran.
    if (_disposed || gen != _generation) {
      if (_sensitiveText != text) {
        await _clearIfMatching(text);
      }
      return;
    }

    final secs = ttl.inSeconds < 1 ? 1 : ttl.inSeconds;
    _remainingSeconds = secs;
    notifyListeners();

    _tickTimer = Timer.periodic(const Duration(seconds: 1), (timer) {
      if (_disposed || gen != _generation) {
        timer.cancel();
        if (identical(_tickTimer, timer)) {
          _tickTimer = null;
        }
        return;
      }
      final rem = (_remainingSeconds ?? 1) - 1;
      if (rem <= 0) {
        timer.cancel();
        if (identical(_tickTimer, timer)) {
          _tickTimer = null;
        }
        unawaited(clearNow());
      } else {
        _remainingSeconds = rem;
        notifyListeners();
      }
    });
  }

  /// Immediately clears the OS clipboard if it still holds Pyxis's copied
  /// sensitive text, and resets the countdown state.
  Future<void> clearNow() async {
    _generation++;
    _tickTimer?.cancel();
    _tickTimer = null;
    final expected = _sensitiveText;
    _sensitiveText = null;
    final wasActive = _remainingSeconds != null;
    _remainingSeconds = null;
    if (wasActive && !_disposed) {
      notifyListeners();
    }
    if (expected == null) return;
    await _clearIfMatching(expected);
  }

  @override
  void dispose() {
    _disposed = true;
    _generation++;
    _tickTimer?.cancel();
    _tickTimer = null;
    final expected = _sensitiveText;
    _sensitiveText = null;
    _remainingSeconds = null;
    if (expected != null) {
      unawaited(_clearIfMatching(expected));
    }
    super.dispose();
  }
}
