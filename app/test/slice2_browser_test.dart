import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/features/browser/vault_tree.dart';

import 'fake_backend.dart';

void main() {
  final sampleList = FfiEntryList(
    entries: [
      FfiEntryInfo(
        id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        name: 'img10.jpg',
        size: BigInt.from(2000),
        kind: 'image',
        tags: const ['Beach'],
      ),
      FfiEntryInfo(
        id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        name: 'img2.jpg',
        size: BigInt.from(500),
        kind: 'image',
        tags: const ['Beach', 'Family'],
      ),
      FfiEntryInfo(
        id: 'cccccccccccccccccccccccccccccccc',
        name: 'Trips/Paris/eiffel.jpg',
        size: BigInt.from(4000),
        kind: 'image',
        tags: const ['Travel'],
      ),
      FfiEntryInfo(
        id: 'dddddddddddddddddddddddddddddddd',
        name: 'Trips/clip.mp4',
        size: BigInt.from(9000),
        kind: 'video',
        tags: const [],
      ),
    ],
    folders: const ['EmptyDir', 'Trips/Paris'],
    tags: [
      FfiTagCount(name: 'Beach', count: BigInt.from(2)),
      FfiTagCount(name: 'Family', count: BigInt.from(1)),
      FfiTagCount(name: 'Travel', count: BigInt.from(1)),
    ],
    tagsReadOnly: false,
  );

  group('Slice 2 vault_tree pure logic', () {
    test('lists top-level folders first (including empty folders) then natural-sorted files', () {
      final items = listBrowserItems(list: sampleList, folder: '');
      expect(items.map((i) => i.name).toList(), [
        'EmptyDir',
        'Trips',
        'img2.jpg',
        'img10.jpg',
      ]);
      expect(items[0].isFolder, isTrue);
      expect(items[0].fileCount, 0);
      expect(items[1].isFolder, isTrue);
      expect(items[1].fileCount, 2);
    });

    test('nested folder listing, breadcrumbs, and parentFolderOf work accurately', () {
      final items = listBrowserItems(list: sampleList, folder: 'Trips');
      expect(items.map((i) => i.name).toList(), ['Paris', 'clip.mp4']);
      expect(
        breadcrumbsOf('Trips/Paris').map((c) => c.label).toList(),
        ['Vault', 'Trips', 'Paris'],
      );
      expect(parentFolderOf('Trips/Paris'), 'Trips');
      expect(parentFolderOf('Trips'), '');
    });

    test('search and tag filters work case-insensitively across whole vault or folder', () {
      final bySearch = listBrowserItems(
        list: sampleList,
        folder: '',
        search: 'EIFFEL',
        searchWholeVault: true,
      );
      expect(bySearch.length, 1);
      expect(bySearch.first.name, 'eiffel.jpg');

      final byTag = listBrowserItems(
        list: sampleList,
        folder: '',
        activeTags: {'beach', 'family'},
      );
      expect(byTag.map((i) => i.name).toList(), ['img2.jpg']);
    });

    test('imagesInScope respects recursive vs folder-only and path order', () {
      final topOnly = imagesInScope(sampleList, folder: '', recursive: false);
      expect(topOnly.map((e) => e.name).toList(), ['img2.jpg', 'img10.jpg']);

      final recursive = imagesInScope(sampleList, folder: '', recursive: true);
      expect(recursive.map((e) => e.name).toList(), [
        'img2.jpg',
        'img10.jpg',
        'Trips/Paris/eiffel.jpg',
      ]);
    });

    test('BrowserController sorts again only when something is different', () async {
      final backend = FakePyxisBackend(initialEntries: sampleList.entries);
      final app = PyxisAppController(backend);
      final browser = BrowserController(app);
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });
      await app.unlockWithPassword('correct-horse-battery');

      final items = browser.visibleItems;
      expect(items, isNotEmpty);
      expect(identical(browser.visibleItems, items), isTrue);
      expect(identical(browser.folderTree, browser.folderTree), isTrue);

      browser.setSort(SortKey.name, dir: SortDir.desc);
      expect(
        browser.visibleItems.map((i) => i.name),
        isNot(items.map((i) => i.name)),
      );
      browser.setSort(SortKey.name, dir: SortDir.asc);
      expect(
        browser.visibleItems.map((i) => i.name),
        items.map((i) => i.name),
      );

      final tree = browser.folderTree;
      await app.refreshVault();
      expect(identical(browser.folderTree, tree), isFalse);

      await app.lockVault();
      browser.resetOnLock();
      expect(browser.visibleItems, isEmpty);
      expect(browser.folderTree.children, isEmpty);
    });

    test('BrowserController.resetOnLock wipes folder, search, tags, selection, and toast', () async {
      final backend = FakePyxisBackend(
        initialEntries: sampleList.entries,
        initialFolders: sampleList.folders,
      );
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      browser.navigateTo('Trips');
      browser.setSearch('clip');
      browser.toggleTagFilter('Beach');
      browser.toggleSelect('e:dddddddddddddddddddddddddddddddd');
      browser.setToast('Sensitive filename');

      browser.resetOnLock();

      expect(browser.currentFolder, isEmpty);
      expect(browser.searchQuery, isEmpty);
      expect(browser.activeTags, isEmpty);
      expect(browser.selectedKeys, isEmpty);
      expect(browser.toast, isNull);
    });
  });

  group('Slice 2 VaultShell widget tests', () {
    testWidgets('navigates folders, filters by search, selects and deletes entries', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final backend = FakePyxisBackend(
        initialEntries: sampleList.entries,
        initialFolders: sampleList.folders,
      );
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ListenableBuilder(
            listenable: Listenable.merge([app, browser]),
            builder: (_, _) => VaultShell(app: app, browser: browser),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Desktop sidebar + top-level files visible.
      expect(find.text('img2.jpg'), findsOneWidget);
      expect(find.text('img10.jpg'), findsOneWidget);

      // Navigate into folder "Trips" and return via "Vault" breadcrumb.
      browser.navigateTo('Trips');
      await tester.pump();
      expect(find.text('clip.mp4'), findsOneWidget);
      expect(find.text('img2.jpg'), findsNothing);

      await tester.tap(find.text('Vault').first);
      await tester.pump();
      expect(browser.currentFolder, isEmpty);
      expect(find.text('img2.jpg'), findsOneWidget);

      // Search narrows results.
      await tester.enterText(find.byType(TextField).first, 'eiffel');
      await tester.pump();
      expect(find.text('eiffel.jpg'), findsOneWidget);
      expect(find.text('img2.jpg'), findsNothing);

      // Clear search and select an item -> bulk action bar appears -> delete works.
      browser.setSearch('');
      await tester.pump();
      browser.toggleSelect('e:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
      await tester.pump();
      expect(find.text('1 selected'), findsOneWidget);

      await tester.tap(find.text('Delete'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(FilledButton, 'Delete'));
      await tester.pumpAndSettle();

      expect(find.text('img2.jpg'), findsNothing);
      expect(find.text('img10.jpg'), findsOneWidget);
    });

    testWidgets('mobile VaultShell uses compact toolbar and system back walks up folders before exiting', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final backend = FakePyxisBackend(
        initialEntries: sampleList.entries,
        initialFolders: sampleList.folders,
      );
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ListenableBuilder(
            listenable: Listenable.merge([app, browser]),
            builder: (_, _) => VaultShell(app: app, browser: browser),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // At vault root: compact single-row controls (no SegmentedButton) and
      // requires 2 quick back presses to exit (canPop starts false).
      expect(find.byType(SegmentedButton<ViewMode>), findsNothing);
      expect(find.byTooltip('Switch to list view'), findsOneWidget);
      expect(
        tester.widget<PopScope<void>>(find.byType(PopScope<void>)).canPop,
        isFalse,
      );

      // Navigate two levels deep: Trips/Paris.
      browser.navigateTo('Trips/Paris');
      await tester.pumpAndSettle();
      expect(find.byTooltip('Up one folder'), findsOneWidget);
      expect(
        tester.widget<PopScope<void>>(find.byType(PopScope<void>)).canPop,
        isFalse,
      );

      // First system back goes up to Trips (does not exit).
      await tester.binding.handlePopRoute();
      await tester.pumpAndSettle();
      expect(browser.currentFolder, 'Trips');
      expect(
        tester.widget<PopScope<void>>(find.byType(PopScope<void>)).canPop,
        isFalse,
      );

      // Second system back goes up to vault root (still does not exit).
      await tester.binding.handlePopRoute();
      await tester.pumpAndSettle();
      expect(browser.currentFolder, isEmpty);
      expect(
        tester.widget<PopScope<void>>(find.byType(PopScope<void>)).canPop,
        isFalse,
      );

      // First back at vault root arms exit for 2s and prompts the user.
      await tester.binding.handlePopRoute();
      await tester.pump();
      expect(find.text('Press back again to exit'), findsOneWidget);
      expect(
        tester.widget<PopScope<void>>(find.byType(PopScope<void>)).canPop,
        isTrue,
      );

      // After the 2s window expires, back is disarmed again.
      await tester.pump(const Duration(seconds: 3));
      expect(
        tester.widget<PopScope<void>>(find.byType(PopScope<void>)).canPop,
        isFalse,
      );
    });
  });
}
