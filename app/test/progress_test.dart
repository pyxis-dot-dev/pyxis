import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/progress.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/progress_panel.dart';

const _mb = 1024 * 1024;

void main() {
  group('ProgressRateTracker', () {
    test('needs a couple of seconds, then averages the recent speed', () {
      var now = DateTime(2026, 12, 15, 10);
      final rate = ProgressRateTracker(clock: () => now);
      expect(rate.update(0, 1000 * _mb), isNull);
      now = now.add(const Duration(seconds: 1));
      expect(rate.update(100 * _mb, 1000 * _mb), isNull, reason: 'too early');
      now = now.add(const Duration(seconds: 1));
      expect(rate.update(200 * _mb, 1000 * _mb), closeTo(100.0 * _mb, 1));
      // Only the last few seconds count: a slow-down shows up quickly.
      for (var i = 0; i < 10; i++) {
        now = now.add(const Duration(seconds: 1));
        rate.update(200 * _mb + (i + 1) * 10 * _mb, 1000 * _mb);
      }
      now = now.add(const Duration(seconds: 1));
      final slow = rate.update(310 * _mb, 1000 * _mb)!;
      expect(slow, closeTo(10.0 * _mb, 1.5 * _mb));
    });

    test('starts over when the total changes or done goes back', () {
      var now = DateTime(2026, 12, 15, 10);
      final rate = ProgressRateTracker(clock: () => now);
      rate.update(0, 100 * _mb);
      now = now.add(const Duration(seconds: 3));
      expect(rate.update(60 * _mb, 100 * _mb), isNotNull);
      // A new step (another total): no speed until it has history.
      now = now.add(const Duration(seconds: 1));
      expect(rate.update(1 * _mb, 50 * _mb), isNull);
      now = now.add(const Duration(seconds: 3));
      expect(rate.update(31 * _mb, 50 * _mb), closeTo(10.0 * _mb, 1));
      // Same total but back to the start: a new operation.
      now = now.add(const Duration(seconds: 1));
      expect(rate.update(0, 50 * _mb), isNull);
      // An open bar (no total) has no speed.
      expect(rate.update(0, 0), isNull);
    });
  });

  test('time left is rounded and readable', () {
    expect(formatTimeLeft(Duration.zero), 'about 1 s left');
    expect(formatTimeLeft(const Duration(seconds: 7)), 'about 7 s left');
    expect(formatTimeLeft(const Duration(seconds: 41)), 'about 45 s left');
    expect(formatTimeLeft(const Duration(seconds: 89)), 'about 1 min left');
    expect(formatTimeLeft(const Duration(minutes: 17)), 'about 17 min left');
    expect(formatTimeLeft(const Duration(minutes: 60)), 'about 1 h left');
    expect(formatTimeLeft(const Duration(minutes: 125)), 'about 2 h 5 min left');
  });

  test('the line under the bar says how much, how fast and how long', () {
    expect(describeProgress(0, 0, null), isNull);
    expect(describeProgress(512 * _mb, 1024 * _mb, null), '512 MB of 1.00 GB (50%)');
    expect(
      describeProgress(512 * _mb, 1024 * _mb, 64.0 * _mb),
      '512 MB of 1.00 GB (50%) · 64.0 MB/s · about 8 s left',
    );
    expect(
      describeProgress(1024 * _mb, 1024 * _mb, 64.0 * _mb),
      '1.00 GB of 1.00 GB (100%) · 64.0 MB/s',
    );
    expect(
      describeProgress(10 * _mb, 1024 * _mb, 0),
      '10.0 MB of 1.00 GB (0%) · waiting for the disk…',
    );
  });

  test('counts of files or pages are never shown as bytes or a speed', () {
    // The label already says "Extracting (2/3)…": no "2 B of 3 B · 1 B/s".
    expect(describeProgress(2, 3, null, bytes: false), '66%');
    expect(
      describeProgress(30, 120, 0.5, bytes: false),
      '25% · about 3 min left',
    );
    expect(describeProgress(3, 3, 1.0, bytes: false), '100%');
    expect(describeProgress(0, 0, null, bytes: false), isNull);
  });

  testWidgets('ProgressPanel shows the label, the numbers and Cancel', (
    tester,
  ) async {
    var cancelled = false;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: ProgressPanel(
            progress: const ProgressState(
              label: 'Growing vault…',
              done: 512 * _mb,
              total: 1024 * _mb,
              cancellable: true,
              perSecond: 64.0 * _mb,
            ),
            onCancel: () => cancelled = true,
          ),
        ),
      ),
    );
    expect(find.text('Growing vault…'), findsOneWidget);
    expect(
      find.text('512 MB of 1.00 GB (50%) · 64.0 MB/s · about 8 s left'),
      findsOneWidget,
    );
    await tester.tap(find.text('Cancel'));
    expect(cancelled, isTrue);

    // An open bar (writing to disk) has no numbers and no Cancel.
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: ProgressPanel(
            progress: const ProgressState(
              label: 'Writing [3/3] movie.mkv to disk…',
              done: 0,
              total: 0,
              cancellable: false,
            ),
            onCancel: () {},
          ),
        ),
      ),
    );
    expect(find.byKey(const Key('progress-detail')), findsNothing);
    expect(find.text('Cancel'), findsNothing);
  });
}
