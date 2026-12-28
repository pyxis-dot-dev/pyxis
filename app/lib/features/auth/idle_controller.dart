import 'dart:async';

import 'package:flutter/foundation.dart';

/// Offered in Settings, in minutes (0 = off). Same list as Rust `config.rs`.
const List<int> kAutoLockChoices = [0, 1, 5, 15, 30];

/// Show the "locking soon" warning this long before locking (30 seconds).
const int kWarnMs = 30000;

enum IdlePhase { off, idle, warn, lock }

class IdleSnapshot {
  const IdleSnapshot(this.phase, this.leftMs);
  final IdlePhase phase;
  final int leftMs;
}

/// Pure auto-lock phase calculation (ported verbatim from `ui/idle.js`).
IdleSnapshot idlePhase(int nowMs, int lastActivityMs, int minutes) {
  if (minutes <= 0) return const IdleSnapshot(IdlePhase.off, -1);
  final limit = minutes * 60000;
  // Backward clock jump counts as activity: never lock due to negative idle time.
  final idle = nowMs > lastActivityMs ? nowMs - lastActivityMs : 0;
  final leftMs = limit - idle;
  if (leftMs <= 0) return const IdleSnapshot(IdlePhase.lock, 0);
  final warnThreshold = kWarnMs < (limit ~/ 2) ? kWarnMs : (limit ~/ 2);
  if (leftMs <= warnThreshold) return IdleSnapshot(IdlePhase.warn, leftMs);
  return IdleSnapshot(IdlePhase.idle, leftMs);
}

/// Whether the clock should be kept awake right now (ported from `ui/idle.js`).
bool keepsAwake({
  required bool busy,
  required bool playing,
  required bool playbackKeepsUnlocked,
}) {
  return busy || (playing && playbackKeepsUnlocked);
}

/// `"0:42"` style countdown text.
String formatCountdown(int ms) {
  final seconds = ms <= 0 ? 0 : (ms + 999) ~/ 1000;
  final mins = seconds ~/ 60;
  final secs = (seconds % 60).toString().padLeft(2, '0');
  return '$mins:$secs';
}

/// Manages the 1-second idle auto-lock countdown while a vault is unlocked.
class AutoLockController extends ChangeNotifier {
  AutoLockController({
    required this.onAutoLock,
    int Function()? nowMs,
  }) : _nowMs = nowMs ?? (() => DateTime.now().millisecondsSinceEpoch);

  final Future<void> Function() onAutoLock;
  final int Function() _nowMs;

  /// Called when the first hold begins (true) and when the last one ends.
  void Function(bool holding)? onHoldChanged;

  Timer? _timer;
  bool _unlocked = false;
  int _minutes = 15;
  bool _busy = false;
  bool _playing = false;
  final Set<String> _playingSources = {};
  bool _playbackKeepsUnlocked = true;
  int _lastActivityMs = 0;
  int _holds = 0;
  bool _lockOwed = false;
  IdleSnapshot _snapshot = const IdleSnapshot(IdlePhase.off, -1);

  IdleSnapshot get snapshot => _snapshot;
  bool get isUnlocked => _unlocked;
  bool get isWarning => _snapshot.phase == IdlePhase.warn;
  bool get isPlaying => _playing;

  /// A long operation (disc or archive extraction) is holding the lock off.
  bool get isHolding => _holds > 0;

  /// The idle time ran out during a hold: the vault locks when it ends,
  /// and later input does not cancel that.
  bool get lockOwed => _lockOwed;
  String get countdownText =>
      _snapshot.leftMs >= 0 ? formatCountdown(_snapshot.leftMs) : '';

  void configure({
    required int autoLockMinutes,
    required bool playbackKeepsUnlocked,
  }) {
    _minutes = autoLockMinutes;
    _playbackKeepsUnlocked = playbackKeepsUnlocked;
    tick();
  }

  void setUnlocked(bool unlocked) {
    _unlocked = unlocked;
    _lockOwed = false;
    _timer?.cancel();
    _timer = null;
    if (unlocked) {
      _lastActivityMs = _nowMs();
      _snapshot = idlePhase(_lastActivityMs, _lastActivityMs, _minutes);
      _timer = Timer.periodic(const Duration(seconds: 1), (_) => tick());
    } else {
      _playingSources.clear();
      _playing = false;
      _snapshot = const IdleSnapshot(IdlePhase.off, -1);
    }
    notifyListeners();
  }

  void setBusy(bool busy) {
    _busy = busy;
    if (busy) recordActivity();
  }

  /// Keeps the vault unlocked while a long operation runs, without
  /// counting the operation as activity (unlike [setBusy]). If the idle
  /// time runs out meanwhile, the lock waits for the last [endHold]. Pair
  /// every call with [endHold] (or the returned release callback) in a
  /// `finally`.
  VoidCallback beginHold() {
    _holds++;
    if (_holds == 1) onHoldChanged?.call(true);
    var released = false;
    return () {
      if (released) return;
      released = true;
      endHold();
    };
  }

  void endHold() {
    if (_holds == 0) return;
    _holds--;
    if (_holds > 0) return;
    onHoldChanged?.call(false);
    if (_lockOwed && _unlocked) _lockNow();
  }

  /// Tracks playback state per named source (`'video'`, `'audio'`,
  /// `'slideshow'`, etc.) so overlapping sources do not clobber each other.
  void setPlayingSource(String source, bool playing) {
    if (playing) {
      _playingSources.add(source);
    } else {
      _playingSources.remove(source);
    }
    _playing = _playingSources.isNotEmpty;
    if (playing && _playbackKeepsUnlocked) recordActivity();
  }

  void setPlaying(bool playing) => setPlayingSource('default', playing);

  void recordActivity() {
    if (!_unlocked) return;
    _lastActivityMs = _nowMs();
    final next = idlePhase(_lastActivityMs, _lastActivityMs, _minutes);
    if (next.phase != _snapshot.phase || next.leftMs != _snapshot.leftMs) {
      _snapshot = next;
      notifyListeners();
    }
  }

  /// Evaluates the countdown at the current clock time (public for unit tests).
  void tick() {
    if (!_unlocked) return;
    final now = _nowMs();
    if (keepsAwake(
      busy: _busy,
      playing: _playing,
      playbackKeepsUnlocked: _playbackKeepsUnlocked,
    )) {
      _lastActivityMs = now;
    }
    final next = idlePhase(now, _lastActivityMs, _minutes);
    _snapshot = next;
    if (next.phase == IdlePhase.lock && isHolding) _lockOwed = true;
    notifyListeners();
    if (next.phase == IdlePhase.lock && !isHolding) _lockNow();
  }

  void _lockNow() {
    setUnlocked(false);
    unawaited(onAutoLock());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }
}
