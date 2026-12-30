import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/file_date.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_tree.dart';
import 'package:pyxis/features/container/container_screen.dart';
import 'package:pyxis/features/viewer/gallery_view.dart';

import 'fake_backend.dart';

int _at(int year, int month, int day) =>
    DateTime.utc(year, month, day, 12).millisecondsSinceEpoch ~/ 1000;

FfiEntryInfo _file(
  String name,
  String kind, {
  int? taken,
  int? takenOffset,
  int? modified,
  int? savedAt,
}) => FfiEntryInfo(
  id: name,
  name: name,
  size: BigInt.from(1000),
  kind: kind,
  tags: const [],
  taken: taken,
  takenOffset: takenOffset,
  modified: modified,
  savedAt: savedAt,
);

final _files = [
  _file('old.jpg', 'image', taken: _at(2024, 7, 1)),
  _file('trip/new.jpg', 'image', taken: _at(2026, 7, 2)),
  _file('trip/film.mp4', 'video', taken: _at(2026, 7, 20), takenOffset: 0),
  _file('letter.txt', 'text', modified: _at(2025, 3, 5)),
  _file('unknown.jpg', 'image'),
];

FfiEntryList _list() => FfiEntryList(
  entries: _files,
  folders: const [],
  tags: const [],
  tagsReadOnly: false,
);

void main() {
  test('the date taken counts before the others, on the camera\'s clock', () {
    final noon = _at(2026, 7, 1);
    final photo = _file('a', 'image', taken: noon, takenOffset: 540, modified: 5);
    expect('${photo.date!.source.label} ${photo.date}', 'Taken 2026-07-01 12:00');
    expect(_file('a', 'x', modified: noon, savedAt: 5).date!.source, DateSource.modified);
    expect(_file('a', 'x', savedAt: noon).date!.source, DateSource.saved);
    expect(_file('a', 'x').date, isNull);
    // A video that says it only in UTC is shown in the time of this device.
    final here = DateTime.fromMillisecondsSinceEpoch(noon * 1000);
    final film = _file('a', 'video', taken: noon, takenOffset: 0);
    expect(film.date!.time.hour, here.hour);
  });

  test('files are sorted by date, and what has none comes last', () {
    List<String> names(SortDir dir) => [
      for (final item in listBrowserItems(
        list: _list(),
        folder: '',
        sortKey: SortKey.date,
        sortDir: dir,
      ))
        item.name,
    ];
    expect(names(SortDir.desc), ['trip', 'letter.txt', 'old.jpg', 'unknown.jpg']);
    expect(names(SortDir.asc), ['trip', 'old.jpg', 'letter.txt', 'unknown.jpg']);
  });

  test('the timeline has the photos and videos of all folders by month', () {
    List<(String?, List<String>)> months(String folder) => [
      for (final group in groupByMonth(
        listBrowserItems(list: _list(), folder: folder, timeline: true),
      ))
        (group.month, [for (final item in group.items) item.name]),
    ];
    expect(months('').toString(), [
      ('July 2026', ['film.mp4', 'new.jpg']),
      ('July 2024', ['old.jpg']),
      ('No date', ['unknown.jpg']),
    ].toString());
    expect(months('trip').toString(), [
      ('July 2026', ['film.mp4', 'new.jpg']),
    ].toString());
  });

  test('folders have no month, and undated files their own', () {
    final items = [
      BrowserItem.folder(path: 'a', name: 'a', fileCount: 0),
      BrowserItem.file(_file('b', 'text')),
    ];
    expect(groupByMonth(items).map((g) => g.month), [null, 'No date']);
    expect(groupByMonth(const []), isEmpty);
  });

  group('in the app', () {
    late FakePyxisBackend backend;
    late PyxisAppController app;
    late BrowserController browser;

    setUp(() async {
      backend = FakePyxisBackend(initialEntries: _files);
      app = PyxisAppController(backend);
      browser = BrowserController(app);
      await app.unlockWithPassword('correct-horse-battery');
    });
    tearDown(() async {
      browser.dispose();
      app.dispose();
      await backend.shutdown();
    });

    Future<void> show(WidgetTester tester, Widget child) => tester.pumpWidget(
      MaterialApp(
        theme: buildPyxisTheme(),
        home: Scaffold(body: child),
      ),
    );

    testWidgets('the timeline shows the months', (tester) async {
      browser.setViewMode(ViewMode.timeline);
      await show(
        tester,
        ListenableBuilder(
          listenable: browser,
          builder: (_, _) => VaultGalleryView(
            app: app,
            browser: browser,
            items: browser.visibleItems,
          ),
        ),
      );
      expect(find.text('July 2026'), findsOneWidget);
      browser.setViewMode(ViewMode.grid);
      await tester.pump();
      expect(find.text('July 2026'), findsNothing);
      browser.setSort(SortKey.date);
      expect(browser.sortDir, SortDir.desc);
      await tester.pump();
      expect(find.text('March 2025'), findsOneWidget);
    });

    testWidgets('dates of older files are looked up on demand', (tester) async {
      backend.datesInFiles = {'unknown.jpg': _at(2020, 1, 1)};
      await show(tester, ContainerScreen(app: app));
      await tester.pumpAndSettle();
      final button = find.byKey(const Key('find-dates'));
      await tester.scrollUntilVisible(
        button,
        200,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.ensureVisible(button);
      await tester.pumpAndSettle();
      await tester.tap(button);
      await tester.pumpAndSettle();
      expect(button, findsNothing, reason: 'all dates are known');
      final entry = app.entryList!.entries.firstWhere((e) => e.id == 'unknown.jpg');
      expect(entry.date!.time.year, 2020);
    });
  });
}
