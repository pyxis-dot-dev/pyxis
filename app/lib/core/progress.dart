// Speed, time left and the "x of y" line under a progress bar.
//
// A grow or an import onto a USB stick can run for many minutes. A bare bar
// that moves a pixel every few seconds looks frozen, so the bar also says how
// much is done, how fast it is going and about how long is left.

import 'package:pyxis/core/format.dart';

/// Measures how fast `done` grows, over the last few seconds.
///
/// Feed it every progress update. It starts over when the total changes or
/// `done` goes back, i.e. when a new step or operation begins.
class ProgressRateTracker {
  ProgressRateTracker({DateTime Function()? clock})
    : _clock = clock ?? DateTime.now;

  /// Rate is averaged over about this much time.
  static const window = Duration(seconds: 8);

  /// No rate is shown before this much time has passed (too noisy).
  static const minSpan = Duration(seconds: 2);

  final DateTime Function() _clock;
  final List<_Sample> _samples = [];
  int? _total;

  void reset() {
    _samples.clear();
    _total = null;
  }

  /// Bytes per second, or null while there is not enough to tell.
  double? update(int done, int total) {
    final now = _clock();
    if (total <= 0) {
      reset();
      return null;
    }
    if (total != _total || (_samples.isNotEmpty && done < _samples.last.done)) {
      _samples.clear();
      _total = total;
    }
    _samples.add(_Sample(now, done));
    while (_samples.length > 2 &&
        now.difference(_samples[1].at) >= window) {
      _samples.removeAt(0);
    }
    final first = _samples.first;
    final span = now.difference(first.at);
    if (span < minSpan) return null;
    final bytes = done - first.done;
    if (bytes < 0) return null;
    return bytes / (span.inMicroseconds / Duration.microsecondsPerSecond);
  }
}

class _Sample {
  _Sample(this.at, this.done);
  final DateTime at;
  final int done;
}

/// "about 15 min left", "about 40 s left", "about 1 h 5 min left".
String formatTimeLeft(Duration d) {
  final s = d.inSeconds < 1 ? 1 : d.inSeconds;
  if (s < 60) {
    // Round to 5 s so the text does not flicker every update.
    final rounded = s < 10 ? s : ((s + 4) ~/ 5) * 5;
    return 'about $rounded s left';
  }
  final minutes = (s + 30) ~/ 60;
  if (minutes < 60) return 'about $minutes min left';
  final h = minutes ~/ 60;
  final m = minutes % 60;
  return m == 0 ? 'about $h h left' : 'about $h h $m min left';
}

/// The line under a progress bar: "1.20 GB of 100 GB (1%) · 95.0 MB/s ·
/// about 17 min left". Null when the operation has no size (an open bar).
///
/// With [bytes] false, `done`/`total` count items (files, pages) that the
/// label already names ("Checking… 3/120"), so the line is only the
/// percentage and the time left: "2% · about 2 min left".
String? describeProgress(
  int done,
  int total,
  double? perSecond, {
  bool bytes = true,
}) {
  if (total <= 0) return null;
  final d = done.clamp(0, total);
  final percent = (d * 100 ~/ total);
  final rate = perSecond;
  if (!bytes) {
    final parts = ['$percent%'];
    if (rate != null && rate > 0 && d < total) {
      final left = (total - d) / rate;
      parts.add(formatTimeLeft(Duration(seconds: left.ceil())));
    }
    return parts.join(' · ');
  }
  final parts = ['${formatSize(d)} of ${formatSize(total)} ($percent%)'];
  if (rate != null) {
    if (rate >= 1) {
      parts.add('${formatSize(rate.round())}/s');
      if (d < total) {
        final left = (total - d) / rate;
        parts.add(formatTimeLeft(Duration(seconds: left.ceil())));
      }
    } else if (d < total) {
      parts.add('waiting for the disk…');
    }
  }
  return parts.join(' · ');
}
