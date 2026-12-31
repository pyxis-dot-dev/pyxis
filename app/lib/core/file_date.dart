import 'package:pyxis/bridge/dto.dart';

enum DateSource {
  taken('Taken'),
  modified('Changed'),
  saved('Saved in vault');

  const DateSource(this.label);
  final String label;
}

/// The date that says most about a file, and where it is from.
///
/// [time] is what a clock on the wall showed, in the fields of a UTC
/// [DateTime]: a photo taken at noon in Tokyo stays one taken at noon.
class FileDate {
  const FileDate(this.time, this.source);

  final DateTime time;
  final DateSource source;

  /// The same for all files of one month.
  int get month => time.year * 12 + time.month - 1;

  /// "2026-12-25 09:30"
  @override
  String toString() {
    String two(int n) => n.toString().padLeft(2, '0');
    return '${time.year}-${two(time.month)}-${two(time.day)} '
        '${two(time.hour)}:${two(time.minute)}';
  }
}

extension FileDateOf on FfiEntryInfo {
  FileDate? get date {
    final taken = this.taken?.toInt();
    if (taken != null) {
      // Videos often say when, but only in UTC.
      return FileDate(
        kind == 'video' && takenOffset == 0 ? _here(taken) : _utc(taken),
        DateSource.taken,
      );
    }
    final modified = this.modified?.toInt();
    if (modified != null) return FileDate(_here(modified), DateSource.modified);
    final saved = savedAt?.toInt();
    if (saved != null) return FileDate(_here(saved), DateSource.saved);
    return null;
  }

  /// If the vault could still find out when this photo or video was taken.
  bool get lacksTakenDate =>
      taken == null && (kind == 'image' || kind == 'video');
}

DateTime _utc(int seconds) =>
    DateTime.fromMillisecondsSinceEpoch(seconds * 1000, isUtc: true);

/// What the clocks showed here at that moment.
DateTime _here(int seconds) {
  final t = _utc(seconds).toLocal();
  return DateTime.utc(t.year, t.month, t.day, t.hour, t.minute, t.second);
}

const _months = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
];

String monthLabel(DateTime time) => '${_months[time.month - 1]} ${time.year}';
