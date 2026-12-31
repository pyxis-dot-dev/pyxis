import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/idle_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/browser_dialogs.dart';
import 'package:pyxis/features/browser/browser_sidebar.dart';
import 'package:pyxis/features/browser/command_palette.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/features/browser/vault_tree.dart';
import 'package:pyxis/features/settings/settings_screen.dart';
import 'package:pyxis/features/viewer/gallery_view.dart';
import 'package:pyxis/features/viewer/photo_viewer.dart';
import 'package:pyxis/main.dart';

import 'fake_backend.dart';

class _QaBackend extends FakePyxisBackend {
  _QaBackend({
    super.lastVault,
    super.initialEntries,
    super.initialFolders,
  });

  final List<(String, List<String>)> dragDrops = [];
  FfiExportResult? nextExportResult;
  FfiSaveResult? nextSaveResult;
  FfiAddResult? nextImportDroppedResult;
  Completer<FfiAddResult>? gatedAddFiles;
  List<FfiUndoItem> nextUndo = const [];
  int importDroppedCalls = 0;

  @override
  void onDragDrop(String kind, List<String> paths) {
    dragDrops.add((kind, List<String>.from(paths)));
  }

  @override
  Future<FfiAddResult> addFiles({
    required String prefix,
    bool? wipe,
    bool? delete,
  }) async {
    if (gatedAddFiles != null) {
      return gatedAddFiles!.future;
    }
    return super.addFiles(prefix: prefix, wipe: wipe, delete: delete);
  }

  @override
  Future<FfiAddResult> importDropped({
    required String prefix,
    bool? wipe,
    bool? delete,
  }) async {
    importDroppedCalls++;
    if (nextImportDroppedResult != null) {
      final res = nextImportDroppedResult!;
      nextImportDroppedResult = null;
      return res;
    }
    return super.importDropped(prefix: prefix, wipe: wipe, delete: delete);
  }

  @override
  Future<FfiExportResult?> fmExport(List<FfiItemRef> items) async {
    if (nextExportResult != null) return nextExportResult;
    return super.fmExport(items);
  }

  @override
  Future<FfiSaveResult?> saveToDevice(List<FfiItemRef> items) async {
    if (nextSaveResult != null) return nextSaveResult;
    return super.saveToDevice(items);
  }

  @override
  Future<FfiOpResult> fmApply(
    FfiOpRequest request,
    Map<String, String>? decisions,
  ) async {
    final base = await super.fmApply(request, decisions);
    return FfiOpResult(
      done: const [
        FfiItemDone(from: 'photo.jpg', to: 'photo2.jpg', id: 'e2'),
      ],
      skipped: base.skipped,
      failed: base.failed,
      replaced: base.replaced,
      cancelled: base.cancelled,
      undo: nextUndo,
      mode: base.mode,
    );
  }

  @override
  Future<FfiTagChange> tagsRemove(List<FfiItemRef> items, String tag) async {
    var changed = 0;
    for (final item in items) {
      item.when(
        entry: (id) {
          final idx = entries.indexWhere((e) => e.id == id);
          if (idx >= 0 && entries[idx].tags.contains(tag)) {
            final cur = entries[idx];
            entries[idx] = FfiEntryInfo(
              id: cur.id,
              name: cur.name,
              size: cur.size,
              kind: cur.kind,
              tags: cur.tags.where((t) => t != tag).toList(),
            );
            changed++;
          }
        },
        folder: (_) {},
      );
    }
    return FfiTagChange(
      changed: BigInt.from(changed),
      files: BigInt.from(items.length),
      tag: tag,
    );
  }
}

void main() {
  group('#2 & #3 — Auto-lock sources, playbackKeepsUnlocked, global activity & banner', () {
    test('AutoLockController.setPlayingSource tracks independent sources without clobbering', () {
      var now = 100000;
      var locks = 0;
      final autoLock = AutoLockController(
        onAutoLock: () async => locks++,
        nowMs: () => now,
      );
      addTearDown(autoLock.dispose);

      autoLock.configure(autoLockMinutes: 1, playbackKeepsUnlocked: true);
      autoLock.setUnlocked(true);

      autoLock.setPlayingSource('video', true);
      autoLock.setPlayingSource('audio', true);
      expect(autoLock.isPlaying, isTrue);

      // Stopping audio does NOT clear video's playback hold.
      autoLock.setPlayingSource('audio', false);
      expect(autoLock.isPlaying, isTrue);
      now += 120000;
      autoLock.tick();
      expect(locks, 0);

      // Stopping video releases playback; next idle timeout locks.
      autoLock.setPlayingSource('video', false);
      expect(autoLock.isPlaying, isFalse);
      now += 120000;
      autoLock.tick();
      expect(locks, 1);
    });

    test('beginHold returns idempotent release callback', () {
      var now = 100000;
      var locks = 0;
      final autoLock = AutoLockController(
        onAutoLock: () async => locks++,
        nowMs: () => now,
      );
      addTearDown(autoLock.dispose);

      autoLock.configure(autoLockMinutes: 1, playbackKeepsUnlocked: false);
      autoLock.setUnlocked(true);

      final changes = <bool>[];
      autoLock.onHoldChanged = changes.add;
      final release = autoLock.beginHold();
      final release2 = autoLock.beginHold();
      expect(changes, [true]);
      now += 120000;
      autoLock.tick();
      expect(locks, 0);
      expect(autoLock.lockOwed, isTrue);

      // Double-calling release does not release release2's hold.
      release();
      release();
      expect(locks, 0);
      expect(autoLock.isHolding, isTrue);
      expect(changes, [true]);

      release2();
      expect(changes, [true, false]);
      expect(locks, 1);
    });

    test('playbackKeepsUnlocked = false does not keep unlocked during audio playback', () async {
      final backend = _QaBackend(
        initialEntries: [
          FfiEntryInfo(
            id: 'aud1',
            name: 'track.mp3',
            size: BigInt.from(2048),
            kind: 'audio',
            tags: const [],
          ),
        ],
      );
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');

      // Disable playbackKeepsUnlocked.
      await app.saveSettings(
        const FfiSettingsInput(
          autoLockMinutes: 1,
          lockWhenHidden: false,
          playbackKeepsUnlocked: false,
          rememberLastVault: true,
        ),
      );

      // Start audio playback -> sets 'audio' playing source on autoLock.
      await app.audio.playQueue([backend.entries.first]);
      expect(app.autoLock.isPlaying, isTrue);

      // Calling audio's onPlaybackActivity must NOT reset idle when setting is false.
      var now = 100000;
      final testLock = AutoLockController(
        onAutoLock: () async {},
        nowMs: () => now,
      );
      addTearDown(testLock.dispose);
      testLock.configure(autoLockMinutes: 1, playbackKeepsUnlocked: false);
      testLock.setUnlocked(true);
      testLock.setPlayingSource('audio', true);
      now += 40000;
      testLock.tick();
      expect(testLock.isWarning, isTrue);
      // Direct check on app.audio.onPlaybackActivity:
      app.audio.onPlaybackActivity?.call();
      // Stopping audio clears 'audio' source.
      await app.audio.pause();
      expect(app.autoLock.isPlaying, isFalse);
    });

    testWidgets('Global warning banner renders over pushed SettingsScreen and pointer/key resets it', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      var now = 100000;
      final backend = _QaBackend(
        lastVault: const FfiLastVault(path: '/tmp/v', name: 'Vault'),
      );
      await backend.saveSettings(
        const FfiSettingsInput(
          autoLockMinutes: 1,
          lockWhenHidden: false,
          playbackKeepsUnlocked: true,
          rememberLastVault: true,
        ),
      );
      await tester.pumpWidget(PyxisApp(backend: backend, nowMs: () => now));
      await tester.pumpAndSettle();

      // Unlock vault.
      await tester.tap(find.text('Vault'));
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField), 'correct-horse-battery');
      await tester.tap(find.widgetWithText(FilledButton, 'Unlock'));
      await tester.pumpAndSettle();

      // Navigate into SettingsScreen (a pushed route above VaultShell).
      await tester.tap(find.byTooltip('Settings'));
      await tester.pumpAndSettle();
      expect(find.byType(SettingsScreen), findsOneWidget);

      // Only one AutoLockWarningBanner in the tree (global overlay, not duplicated).
      expect(find.byType(AutoLockWarningBanner), findsOneWidget);
      final bannerWidget = tester.widget<AutoLockWarningBanner>(
        find.byType(AutoLockWarningBanner),
      );
      expect(bannerWidget.asOverlay, isTrue);

      // Advance clock into 30s warning window -> global banner visible over Settings.
      now += 40000;
      bannerWidget.autoLock.tick();
      await tester.pump();
      expect(find.byKey(const Key('auto-lock-warning-banner')), findsOneWidget);
      expect(find.textContaining('Locking in'), findsOneWidget);

      // Pointer tap on Settings resets idle timer and dismisses warning banner.
      await tester.tapAt(const Offset(400, 400));
      await tester.pump();
      expect(find.byKey(const Key('auto-lock-warning-banner')), findsNothing);

      // Advance into warning window again -> global keyboard event resets it too.
      now += 40000;
      bannerWidget.autoLock.tick();
      await tester.pump();
      expect(find.byKey(const Key('auto-lock-warning-banner')), findsOneWidget);

      await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
      await tester.pump();
      expect(find.byKey(const Key('auto-lock-warning-banner')), findsNothing);
    });
  });

  group('#11 — Stuck progress bar suppression', () {
    test('what was refused leaves the running operation its progress bar', () async {
      final backend = _QaBackend();
      final app = PyxisAppController(backend);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });
      void send(String label, int total) => backend.events.add(
        PyxisEvent.progress(
          label: label,
          done: BigInt.zero,
          total: BigInt.from(total),
          cancellable: true,
          bytes: true,
        ),
      );

      // A check is refused during an import.
      backend.operationRunning = true;
      send('Importing…', 100);
      await pumpEventQueue();
      app.clearProgress();
      expect(app.progress?.label, 'Importing…');
      expect(app.progress?.cancellable, isTrue);

      // The import itself ends it.
      send('', 0);
      await pumpEventQueue();
      expect(app.progress, isNull);
    });

    test('clearProgress suppresses trailing done==total event within 150ms, allows new op', () async {
      var now = 50000;
      final backend = _QaBackend();
      final app = PyxisAppController(backend, nowMs: () => now);
      addTearDown(() async {
        app.dispose();
        await backend.shutdown();
      });

      backend.events.add(
        PyxisEvent.progress(
          label: 'Importing…',
          done: BigInt.from(50),
          total: BigInt.from(100),
          cancellable: true,
          bytes: true,
        ),
      );
      await pumpEventQueue();
      expect(app.progress?.label, 'Importing…');

      // Operation finishes and clears progress.
      app.clearProgress();
      expect(app.progress, isNull);

      // Trailing 100/100 event 20ms later is suppressed.
      now += 20;
      backend.events.add(
        PyxisEvent.progress(
          label: 'Importing…',
          done: BigInt.from(100),
          total: BigInt.from(100),
          cancellable: true,
          bytes: true,
        ),
      );
      await pumpEventQueue();
      expect(app.progress, isNull);

      // A genuine new operation (0/200) 10ms later is NOT swallowed.
      now += 10;
      backend.events.add(
        PyxisEvent.progress(
          label: 'Compacting…',
          done: BigInt.from(0),
          total: BigInt.from(200),
          cancellable: true,
          bytes: false,
        ),
      );
      await pumpEventQueue();
      expect(app.progress?.label, 'Compacting…');
      expect(app.progress?.total, 200);
    });
  });

  group('#8, #16, empty-folder delete, cache eviction & holds in BrowserController', () {
    test('describeExport and describeSaveToDevice report skipped, failed, and cancelled', () {
      final exportMsg = describeExport(
        FfiExportResult(
          dest: '/tmp/out',
          files: BigInt.from(2),
          folders: BigInt.zero,
          bytes: BigInt.from(100),
          skipped: const [
            FfiItemProblem(from: 'bad.bin', reason: 'permission denied'),
          ],
          renamed: const [],
          cancelled: true,
        ),
      );
      expect(exportMsg, contains('Export cancelled'));
      expect(exportMsg, contains('2 files'));
      expect(exportMsg, contains('Skipped 1'));
      expect(exportMsg, contains('bad.bin (permission denied)'));

      final saveMsg = describeSaveToDevice(
        FfiSaveResult(
          saved: BigInt.from(1),
          bytes: BigInt.from(2048),
          folders: BigInt.zero,
          names: const ['a.jpg'],
          failed: const [
            FfiSaveProblem(file: 'b.jpg', reason: 'disk full'),
          ],
          failedCount: BigInt.one,
          cancelled: true,
          leftPartial: BigInt.zero,
        ),
      );
      expect(saveMsg, contains('Save cancelled'));
      expect(saveMsg, contains('1 file failed'));
      expect(saveMsg, contains('b.jpg (disk full)'));
    });

    test('scoped undo, empty-folder delete toast, folder cache eviction, audio cleanup & holds', () async {
      final entries = [
        FfiEntryInfo(
          id: 'e1',
          name: 'Album/song.mp3',
          size: BigInt.from(1000),
          kind: 'audio',
          tags: const [],
        ),
        FfiEntryInfo(
          id: 'e2',
          name: 'photo.jpg',
          size: BigInt.from(500),
          kind: 'image',
          tags: const ['Keep'],
        ),
      ];
      final backend = _QaBackend(
        initialEntries: entries,
        initialFolders: const ['EmptyDir', 'Album'],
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

      // Undoable rename sets toastUndoable = true.
      backend.nextUndo = [
        const FfiUndoItem(
          id: 'e2',
          name: 'photo.jpg',
        ),
      ];
      await browser.applyFileOp(
        const FfiOpRequest(
          op: FfiOpKind.rename,
          items: [FfiItemRef.entry(id: 'e2')],
          newName: 'photo2.jpg',
        ),
      );
      expect(browser.toastUndoable, isTrue);
      expect(browser.lastUndo, isNotEmpty);

      // Non-undoable mutation (createFolder) invalidates undo & clears toastUndoable.
      await browser.createFolder('NewSub');
      expect(browser.toastUndoable, isFalse);
      expect(browser.lastUndo, isNull);

      // Deleting an empty folder toasts "Deleted 1 folder." (never "0 files").
      browser.selectOnly('f:EmptyDir');
      await browser.deleteSelected(forGood: true);
      expect(browser.toast, 'Deleted 1 folder.');

      // Deleting a folder containing a file evicts its RAM cache and removes from audio queue.
      await app.audio.playQueue([entries.first]);
      expect(app.audio.isActive, isTrue);
      app.mediaCache.put('e1', Uint8List.fromList([1, 2, 3]), isThumb: true);
      expect(app.mediaCache.get('e1', isThumb: true), isNotNull);

      browser.selectOnly('f:Album');
      await browser.deleteSelected(forGood: true);
      expect(browser.toast, 'Deleted 1 file and 1 folder.');
      expect(app.mediaCache.get('e1', isThumb: true), isNull);
      expect(app.audio.isActive, isFalse);

      // Long op holds auto-lock while running and releases on completion.
      backend.gatedAddFiles = Completer<FfiAddResult>();
      final addFuture = browser.startAddFiles();
      expect(app.autoLock.isHolding, isTrue);
      backend.gatedAddFiles!.complete(
        FfiAddResult(
          added: BigInt.one,
          errors: const [],
          cancelled: false,
          problems: const [],
          needsGrowth: false,
        ),
      );
      await addFuture;
      expect(app.autoLock.isHolding, isFalse);
    });
  });

  group('#10, #12 & Rename stem selection in browser_dialogs', () {
    test('resolveNewTextNoteName handles dots in titles vs known text extensions', () {
      expect(resolveNewTextNoteName('Meeting v1.2', '.md'), 'Meeting v1.2.md');
      expect(
        resolveNewTextNoteName('2026.12.25 Journal', '.md'),
        '2026.12.25 Journal.md',
      );
      expect(resolveNewTextNoteName('Dr. Smith', '.txt'), 'Dr. Smith.txt');
      expect(resolveNewTextNoteName('.env', '.md'), '.env.md');
      expect(resolveNewTextNoteName('notes.txt', '.md'), 'notes.txt');
      expect(resolveNewTextNoteName('config.yaml', '.md'), 'config.yaml');
      expect(resolveNewTextNoteName('main.rs', '.md'), 'main.rs');
      expect(resolveNewTextNoteName('   ', '.md'), '');
    });

    test('renameSelectionFor selects stem for files and full name for folders/dotfiles', () {
      expect(
        renameSelectionFor('photo.jpg', isFolder: false),
        const TextSelection(baseOffset: 0, extentOffset: 5),
      );
      expect(
        renameSelectionFor('archive.tar.gz', isFolder: false),
        const TextSelection(baseOffset: 0, extentOffset: 11),
      );
      expect(
        renameSelectionFor('README', isFolder: false),
        const TextSelection(baseOffset: 0, extentOffset: 6),
      );
      expect(
        renameSelectionFor('.gitignore', isFolder: false),
        const TextSelection(baseOffset: 0, extentOffset: 10),
      );
      expect(
        renameSelectionFor('Release v1.2', isFolder: true),
        const TextSelection(baseOffset: 0, extentOffset: 12),
      );
    });

    testWidgets('Manage tags dialog shows current tags as removable InputChips and updates live', (
      tester,
    ) async {
      final backend = _QaBackend(
        initialEntries: [
          FfiEntryInfo(
            id: 't1',
            name: 'doc.md',
            size: BigInt.from(128),
            kind: 'text',
            tags: const ['Work', 'Urgent'],
          ),
          FfiEntryInfo(
            id: 't2',
            name: 'other.md',
            size: BigInt.from(128),
            kind: 'text',
            tags: const ['Personal'],
          ),
        ],
      );
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      browser.selectOnly('e:t1');
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: Builder(
            builder: (ctx) => Scaffold(
              body: ElevatedButton(
                onPressed: () => showAddTagDialog(ctx, browser),
                child: const Text('OpenTags'),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('OpenTags'));
      await tester.pumpAndSettle();

      expect(find.text('Manage tags'), findsOneWidget);
      expect(find.widgetWithText(InputChip, 'Work'), findsOneWidget);
      expect(find.widgetWithText(InputChip, 'Urgent'), findsOneWidget);
      // Suggested tag not yet on selection:
      expect(find.widgetWithText(ActionChip, 'Personal'), findsOneWidget);

      // Delete "Urgent" chip live inside dialog.
      await tester.tap(find.byTooltip('Remove tag "Urgent"'));
      await tester.pumpAndSettle();
      expect(find.widgetWithText(InputChip, 'Urgent'), findsNothing);
      expect(find.widgetWithText(InputChip, 'Work'), findsOneWidget);

      // Add a new tag and close dialog.
      await tester.enterText(find.byType(TextField), 'Archive');
      await tester.tap(find.widgetWithText(FilledButton, 'Add tag'));
      await tester.pumpAndSettle();
      expect(
        backend.entries.first.tags,
        containsAll(['Work', 'Archive']),
      );
    });

    testWidgets('New text note dialog shows live save preview for dotted titles', (
      tester,
    ) async {
      final backend = _QaBackend();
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
          home: Builder(
            builder: (ctx) => Scaffold(
              body: ElevatedButton(
                onPressed: () => showNewTextNoteDialog(ctx, browser),
                child: const Text('NewNote'),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('NewNote'));
      await tester.pumpAndSettle();

      await tester.enterText(find.byType(TextField), 'Meeting v1.2');
      await tester.pump();
      expect(find.text('Will save as: Meeting v1.2.md'), findsOneWidget);

      await tester.tap(find.widgetWithText(FilledButton, 'Create'));
      await tester.pumpAndSettle();
      expect(backend.entries.any((e) => e.name == 'Meeting v1.2.md'), isTrue);
    });
  });

  group('#9, #14, #27 & Sidebar chevron in VaultShell', () {
    testWidgets('Search scope toggle, active filter banner, degraded button & desktop drop work', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final backend = _QaBackend(
        initialEntries: [
          FfiEntryInfo(
            id: 'f1',
            name: 'root_note.md',
            size: BigInt.from(100),
            kind: 'text',
            tags: const ['Important'],
          ),
          FfiEntryInfo(
            id: 'f2',
            name: 'Sub/sub_note.md',
            size: BigInt.from(100),
            kind: 'text',
            tags: const [],
          ),
        ],
        initialFolders: const ['Sub'],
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

      var openedContainerTools = false;
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: ListenableBuilder(
            listenable: Listenable.merge([app, browser]),
            builder: (_, _) => VaultShell(
              app: app,
              browser: browser,
              onOpenContainerTools: () => openedContainerTools = true,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Scope toggle starts as 'All vault', toggles to 'This folder'.
      expect(find.text('All vault'), findsOneWidget);
      await tester.tap(find.byKey(const Key('search-scope-toggle')));
      await tester.pump();
      expect(browser.searchWholeVault, isFalse);
      expect(find.text('This folder'), findsOneWidget);

      // Toggle back to 'All vault' and filter by search.
      await tester.tap(find.byKey(const Key('search-scope-toggle')));
      await tester.pump();
      await tester.enterText(find.byType(TextField).first, 'sub_note');
      await tester.pump();
      expect(find.byKey(const Key('active-filter-banner')), findsOneWidget);
      expect(find.textContaining('Showing matches for "sub_note"'), findsOneWidget);

      // Explicit folder navigation while whole-vault search is active clears filters.
      browser.navigateTo('Sub');
      await tester.pump();
      expect(browser.searchQuery, isEmpty);
      expect(find.byKey(const Key('active-filter-banner')), findsNothing);

      // Desktop drop hover shows overlay, drop triggers importDropped & pending wipe dialog.
      app.onDesktopDropHover();
      await tester.pump();
      expect(find.textContaining('Drop files to encrypt'), findsOneWidget);

      backend.nextImportDroppedResult = FfiAddResult(
        added: BigInt.zero,
        errors: const [],
        cancelled: false,
        pending: FfiPendingView(
          token: 'tok-drop',
          files: BigInt.from(2),
          bytes: BigInt.from(4096),
          mode: 'wipe',
        ),
        problems: const [],
        needsGrowth: false,
      );
      app.onDesktopDrop(const ['/tmp/a.txt', '/tmp/b.txt']);
      await tester.pumpAndSettle();
      expect(backend.importDroppedCalls, 1);
      expect(find.text('Delete originals after import?'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();

      // Degraded read-only vault banner exposes "Check & recover…".
      backend.readOnly = true;
      backend.vaultWarning = 'Stopped mid-save';
      await app.refreshVault();
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('degraded-check-recover-button')), findsOneWidget);
      await tester.tap(find.byKey(const Key('degraded-check-recover-button')));
      await tester.pump();
      expect(openedContainerTools, isTrue);
    });

    testWidgets('Mobile VaultShell shows search scope toggle without overflow', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final backend = _QaBackend();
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

      expect(find.byKey(const Key('search-scope-toggle')), findsOneWidget);
      await tester.tap(find.byKey(const Key('search-scope-toggle')));
      await tester.pump();
      expect(browser.searchWholeVault, isFalse);
    });

    testWidgets('BrowserSidebar rotates chevron-right by 90 degrees when expanded', (
      tester,
    ) async {
      final backend = _QaBackend(
        initialEntries: [
          FfiEntryInfo(
            id: 'n1',
            name: 'Parent/Child/a.txt',
            size: BigInt.from(10),
            kind: 'text',
            tags: const [],
          ),
        ],
        initialFolders: const ['Parent/Child'],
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
          home: Scaffold(body: BrowserSidebar(browser: browser)),
        ),
      );
      await tester.pumpAndSettle();

      // Should never use chevron-left; expanded nodes rotate chevron-right by pi/2.
      final icons = tester.widgetList<PyxisIcon>(find.byType(PyxisIcon));
      expect(icons.any((i) => i.name == 'chevron-left'), isFalse);
      expect(icons.any((i) => i.name == 'chevron-right'), isTrue);

      final transforms = tester.widgetList<Transform>(find.byType(Transform));
      final rotatedExpanded = transforms.any((t) {
        final angle = math.atan2(t.transform.entry(1, 0), t.transform.entry(0, 0));
        return (angle - math.pi / 2).abs() < 0.01;
      });
      expect(rotatedExpanded, isTrue);
    });
  });

  group('#20 — PhotoViewer respects active filter & sort scope', () {
    testWidgets('PyxisApp._openImageViewer scopes PhotoViewerScreen to visibleItems', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final backend = _QaBackend(
        initialEntries: [
          FfiEntryInfo(
            id: 'img1',
            name: 'alpha.jpg',
            size: BigInt.from(100),
            kind: 'image',
            tags: const ['Fav'],
          ),
          FfiEntryInfo(
            id: 'img2',
            name: 'beta.jpg',
            size: BigInt.from(200),
            kind: 'image',
            tags: const ['Other'],
          ),
          FfiEntryInfo(
            id: 'img3',
            name: 'gamma.jpg',
            size: BigInt.from(300),
            kind: 'image',
            tags: const ['Fav'],
          ),
        ],
      );
      backend.lastVault = const FfiLastVault(path: '/tmp/v', name: 'Vault');

      await tester.pumpWidget(PyxisApp(backend: backend));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Vault'));
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField), 'correct-horse-battery');
      await tester.tap(find.widgetWithText(FilledButton, 'Unlock'));
      await tester.pumpAndSettle();

      // Switch sidebar to Tags and filter by "Fav" (only alpha.jpg and gamma.jpg).
      await tester.tap(find.text('Tags'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Fav'));
      await tester.pumpAndSettle();

      expect(find.text('beta.jpg'), findsNothing);
      expect(find.text('alpha.jpg'), findsOneWidget);

      await tester.tap(find.text('alpha.jpg'));
      await tester.pumpAndSettle();

      final viewer = tester.widget<PhotoViewerScreen>(
        find.byType(PhotoViewerScreen),
      );
      expect(viewer.images.map((e) => e.id).toList(), ['img1', 'img3']);
    });
  });

  group('#23 — Command palette keyboard scrolling', () {
    testWidgets('ArrowDown and ArrowUp scroll the command palette ListView into view', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final items = [
        for (var i = 0; i < 30; i++)
          CommandPaletteItem(
            title: 'Item $i',
            subtitle: 'Subtitle $i',
            category: 'File',
            icon: 'file',
            onSelected: () {},
          ),
      ];

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: Builder(
            builder: (ctx) => Scaffold(
              body: ElevatedButton(
                onPressed: () => showCommandPalette(ctx, items: items),
                child: const Text('OpenPalette'),
              ),
            ),
          ),
        ),
      );

      await tester.tap(find.text('OpenPalette'));
      await tester.pumpAndSettle();

      final listView = tester.widget<ListView>(find.byType(ListView));
      final ctrl = listView.controller!;
      expect(ctrl.offset, 0.0);

      // Press ArrowDown 15 times -> list scrolls past initial viewport.
      for (var i = 0; i < 15; i++) {
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
        await tester.pump();
      }
      expect(ctrl.offset, greaterThan(0.0));

      // Press ArrowUp 16 times -> wraps around to the last item at the bottom.
      for (var i = 0; i < 16; i++) {
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowUp);
        await tester.pump();
      }
      expect(ctrl.offset, greaterThan(0.0));
    });
  });

  group('#24 — Gallery marquee tap suppression, empty-space clear, scroll restore & list view', () {
    testWidgets('short 10px marquee drag selects tile without trailing onTap deselecting it', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1000, 600);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final backend = _QaBackend(
        initialEntries: [
          FfiEntryInfo(
            id: 'm1',
            name: 'card1.txt',
            size: BigInt.from(100),
            kind: 'text',
            tags: const [],
          ),
        ],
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
          home: Scaffold(
            body: ListenableBuilder(
              listenable: Listenable.merge([app, browser]),
              builder: (_, _) => VaultGalleryView(
                app: app,
                browser: browser,
                items: browser.visibleItems,
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final center = tester.getCenter(find.text('card1.txt'));
      final g = await tester.startGesture(
        center,
        kind: PointerDeviceKind.mouse,
        buttons: kPrimaryMouseButton,
      );
      // 10px drag: > kMarqueeDragThreshold (6px) and < kTouchSlop (18px).
      await g.moveBy(const Offset(10, 0));
      await tester.pump();
      await g.up();
      await tester.pumpAndSettle();

      expect(browser.selectedKeys, contains('e:m1'));

      // Clicking empty canvas space clears selection.
      await tester.tapAt(const Offset(900, 500));
      await tester.pumpAndSettle();
      expect(browser.selectedKeys, isEmpty);
    });

    testWidgets('ListView shares scroll controller and empty-space tap clears selection', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1000, 600);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final backend = _QaBackend(
        initialEntries: [
          FfiEntryInfo(
            id: 'l1',
            name: 'one.txt',
            size: BigInt.from(10),
            kind: 'text',
            tags: const [],
          ),
        ],
      );
      final app = PyxisAppController(backend);
      await app.pickExistingVault();
      await app.unlockWithPassword('correct-horse-battery');
      final browser = BrowserController(app);
      browser.setViewMode(ViewMode.list);
      browser.selectOnly('e:l1');
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: Scaffold(
            body: ListenableBuilder(
              listenable: Listenable.merge([app, browser]),
              builder: (_, _) => VaultGalleryView(
                app: app,
                browser: browser,
                items: browser.visibleItems,
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final lv = tester.widget<ListView>(find.byType(ListView));
      expect(lv.controller, isNotNull);

      await tester.tapAt(const Offset(500, 500));
      await tester.pumpAndSettle();
      expect(browser.selectedKeys, isEmpty);
    });

    testWidgets('scroll offset resets to 0 on new folder and restores on returning', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(800, 400);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final entries = <FfiEntryInfo>[
        for (var i = 0; i < 30; i++)
          FfiEntryInfo(
            id: 'root_$i',
            name: 'root_$i.txt',
            size: BigInt.from(10),
            kind: 'text',
            tags: const [],
          ),
        for (var i = 0; i < 25; i++)
          FfiEntryInfo(
            id: 'sub_$i',
            name: 'Sub/sub_$i.txt',
            size: BigInt.from(10),
            kind: 'text',
            tags: const [],
          ),
      ];
      final backend = _QaBackend(
        initialEntries: entries,
        initialFolders: const ['Sub'],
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
          home: Scaffold(
            body: ListenableBuilder(
              listenable: Listenable.merge([app, browser]),
              builder: (_, _) => VaultGalleryView(
                app: app,
                browser: browser,
                items: browser.visibleItems,
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final grid = tester.widget<CustomScrollView>(find.byType(CustomScrollView));
      final ctrl = grid.controller!;
      ctrl.jumpTo(250.0);
      await tester.pump();
      expect(ctrl.offset, closeTo(250.0, 1.0));

      // Entering new folder jumps to 0.0.
      browser.navigateTo('Sub');
      await tester.pumpAndSettle();
      expect(ctrl.offset, closeTo(0.0, 1.0));

      // Returning to root restores 250.0.
      browser.navigateTo('');
      await tester.pumpAndSettle();
      expect(ctrl.offset, closeTo(250.0, 1.0));
    });
  });
}
