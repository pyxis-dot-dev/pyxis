// Human-readable formatting and natural path comparison helpers.

String formatSize(int bytes) {
  if (bytes < 0) return '0 B';
  if (bytes < 1024) return '$bytes B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  double value = bytes / 1024;
  var unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex++;
  }
  final formatted = value >= 100
      ? value.toStringAsFixed(0)
      : value >= 10
          ? value.toStringAsFixed(1)
          : value.toStringAsFixed(2);
  return '$formatted ${units[unitIndex]}';
}

String formatCount(int n) {
  final negative = n < 0;
  final digits = n.abs().toString();
  final buf = StringBuffer();
  for (var i = 0; i < digits.length; i++) {
    final remaining = digits.length - i;
    if (i > 0 && remaining % 3 == 0) buf.write(',');
    buf.write(digits[i]);
  }
  return negative ? '-${buf.toString()}' : buf.toString();
}

String plural(int n, String singular, [String? pluralForm]) {
  final word = n == 1 ? singular : (pluralForm ?? '${singular}s');
  return '${formatCount(n)} $word';
}

String formatDuration(Duration d) {
  final totalSeconds = d.inSeconds < 0 ? 0 : d.inSeconds;
  final hours = totalSeconds ~/ 3600;
  final minutes = (totalSeconds % 3600) ~/ 60;
  final seconds = totalSeconds % 60;
  final mm = minutes.toString().padLeft(2, '0');
  final ss = seconds.toString().padLeft(2, '0');
  if (hours > 0) return '$hours:$mm:$ss';
  return '$minutes:$ss';
}

/// "2026-12-25 09:30" in local time, from seconds since 1970.
String formatDateTime(int seconds) {
  final t = DateTime.fromMillisecondsSinceEpoch(seconds * 1000);
  String two(int n) => n.toString().padLeft(2, '0');
  return '${t.year}-${two(t.month)}-${two(t.day)} '
      '${two(t.hour)}:${two(t.minute)}';
}

/// Natural case-insensitive comparison (`img2.jpg` before `img10.jpg`).
int naturalCompare(String a, String b) {
  var ia = 0;
  var ib = 0;
  while (ia < a.length && ib < b.length) {
    final ca = a.codeUnitAt(ia);
    final cb = b.codeUnitAt(ib);
    final da = _isDigit(ca);
    final db = _isDigit(cb);
    if (da && db) {
      var ea = ia;
      while (ea < a.length && _isDigit(a.codeUnitAt(ea))) {
        ea++;
      }
      var eb = ib;
      while (eb < b.length && _isDigit(b.codeUnitAt(eb))) {
        eb++;
      }
      final cmp = _compareNumbers(a, ia, ea, b, ib, eb);
      if (cmp != 0) return cmp;
      final lenCmp = (ea - ia).compareTo(eb - ib);
      if (lenCmp != 0) return lenCmp;
      ia = ea;
      ib = eb;
      continue;
    }
    final la = _toLowerAscii(ca);
    final lb = _toLowerAscii(cb);
    if (la != lb) return la.compareTo(lb);
    ia++;
    ib++;
  }
  return a.length.compareTo(b.length);
}

/// Compares the digits of [a] from [ia] to [ea] with those of [b] as numbers
/// of any length.
int _compareNumbers(String a, int ia, int ea, String b, int ib, int eb) {
  while (ia < ea && a.codeUnitAt(ia) == 0x30) {
    ia++;
  }
  while (ib < eb && b.codeUnitAt(ib) == 0x30) {
    ib++;
  }
  final longer = (ea - ia).compareTo(eb - ib);
  if (longer != 0) return longer;
  for (; ia < ea; ia++, ib++) {
    final cmp = a.codeUnitAt(ia).compareTo(b.codeUnitAt(ib));
    if (cmp != 0) return cmp;
  }
  return 0;
}

bool _isDigit(int c) => c >= 0x30 && c <= 0x39;
int _toLowerAscii(int c) => (c >= 0x41 && c <= 0x5A) ? c + 32 : c;
