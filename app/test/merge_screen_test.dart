import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/vault_shell.dart';
import 'package:pyxis/features/container/merge_screen.dart';

import 'fake_backend.dart';

FfiMergePreview _preview({
  bool sameVault = true,
  bool complete = true,
  bool nothingNew = false,
  List<String> added = const [],
  List<String> deleted = const [],
  List<FfiMergeConflict> conflicts = const [],
  List<FfiMergeUnsure> unsure = const [],
}) => FfiMergePreview(
  inTrash: BigInt.zero,
  sameVault: sameVault,
  complete: complete,
  nothingNew: nothingNew,
  added: added,
  updated: const [],
  deleted: deleted,
  renamed: const [],
  retagged: BigInt.zero,
  conflicts: conflicts,
  unsure: unsure,
  skipped: BigInt.zero,
  tagsLeftOut: BigInt.zero,
  bytes: BigInt.from(2048),
);

FfiMergeConflict _conflict(String id, String name) => FfiMergeConflict(
  id: id,
  ours: FfiMergeSide(name: '$name (conflict abc).jpg', size: BigInt.from(10)),
  theirs: FfiMergeSide(name: '$name.jpg', size: BigInt.from(20)),
);

const _file = FfiMergeCopy(
  path: '/v/vault (conflicted copy).pxc',
  name: 'vault (conflicted copy).pxc',
  isFolder: false,
  isOtherDevice: false,
  needsPassword: false,
  needsKeyfile: false,
);

const _otherVault = FfiMergeCopy(
  path: '/elsewhere/Old',
  name: 'Old',
  isFolder: true,
  isOtherDevice: false,
  needsPassword: true,
  needsKeyfile: true,
);

FfiError _error(String code, String message) =>
    FfiError(code: code, message: message, hint: '', detail: '');

void main() {
  Future<(FakePyxisBackend, PyxisAppController)> unlocked(
    WidgetTester tester, {
    String platform = 'desktop',
  }) async {
    tester.view.physicalSize = const Size(1000, 1600);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final backend = FakePyxisBackend(platform: platform);
    final app = PyxisAppController(backend);
    addTearDown(() async {
      app.dispose();
      await backend.shutdown();
    });
    await app.pickExistingVault();
    expect(await app.unlockWithPassword('correct-horse-battery'), isTrue);
    return (backend, app);
  }

  Future<void> show(WidgetTester tester, PyxisAppController app) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPyxisTheme(),
        home: MergeScreen(app: app),
      ),
    );
    await tester.pumpAndSettle();
  }

  testWidgets('a conflict copy is compared, decided and merged', (
    tester,
  ) async {
    final (backend, app) = await unlocked(tester);
    backend.fakeCopies = [_file];
    backend.openMergeAnswer = (path, password) {
      expect((path, password), (_file.path, null));
      return _preview(
        added: ['new.txt'],
        deleted: ['old.txt'],
        conflicts: [
          _conflict('01', 'a'),
          _conflict('02', 'b'),
          _conflict('03', 'c'),
        ],
        unsure: [
          FfiMergeUnsure(
            id: '04',
            name: 'gone?.txt',
            size: BigInt.one,
            isOurs: true,
          ),
        ],
      );
    };
    await show(tester, app);
    await tester.tap(find.text('Compare…'));
    await tester.pumpAndSettle();
    expect(find.text('new.txt'), findsOneWidget);
    expect(find.text('old.txt'), findsOneWidget);
    expect(find.text('Changed in both copies (3)'), findsOneWidget);

    Finder option(String id, String label) => find.descendant(
      of: find.byKey(Key('merge-conflict-$id')),
      matching: find.textContaining(label),
    );
    await tester.tap(option('02', 'Only this vault'));
    await tester.tap(option('03', 'Only the other version'));
    await tester.tap(find.byKey(const Key('merge-unsure-04')));
    await tester.pump();
    await tester.ensureVisible(find.byKey(const Key('merge-run')));
    await tester.tap(find.byKey(const Key('merge-run')));
    await tester.pumpAndSettle();

    final (decision, grow) = backend.merges.single;
    expect(decision.keepOurs, ['02']);
    expect(decision.keepTheirs, ['03']);
    expect(decision.delete, ['04']);
    expect(grow, isFalse);
    expect(find.byKey(const Key('merge-done')), findsOneWidget);
    expect(app.autoLock.isHolding, isFalse);
  });

  testWidgets('the vault grows only after a yes', (tester) async {
    final (backend, app) = await unlocked(tester);
    backend.fakeCopies = [_file];
    backend.openMergeAnswer = (_, _) => _preview(added: ['big.mkv']);
    backend.onRunMerge = (_, grow) {
      if (!grow) throw _error('container-needs-growth', 'Needs 5 GB more.');
    };
    await show(tester, app);
    await tester.tap(find.text('Compare…'));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('merge-run')));
    await tester.pumpAndSettle();
    expect(find.text('Needs 5 GB more.'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(backend.merges.length, 1);
    expect(find.byKey(const Key('merge-done')), findsNothing);

    await tester.tap(find.byKey(const Key('merge-run')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('merge-grow')));
    await tester.pumpAndSettle();
    expect(backend.merges.map((m) => m.$2), [false, false, true]);
    expect(find.byKey(const Key('merge-done')), findsOneWidget);
  });

  testWidgets('another vault asks for its password and keyfile', (
    tester,
  ) async {
    final (backend, app) = await unlocked(tester);
    backend.nextPickedCopy = _otherVault;
    backend.nextPickedKeyfileName = 'old.key';
    final tried = <String?>[];
    backend.openMergeAnswer = (path, password) {
      tried.add(password);
      if (password != 'the old one') {
        throw _error('wrong-password', 'Wrong password.');
      }
      return _preview(sameVault: false, added: ['x']);
    };
    await show(tester, app);
    expect(find.textContaining('no other copy'), findsOneWidget);
    await tester.tap(find.byKey(const Key('merge-pick')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Choose its keyfile…'));
    await tester.pumpAndSettle();
    expect(find.text('old.key'), findsOneWidget);

    final field = find.byKey(const Key('merge-password'));
    await tester.enterText(field, 'nope');
    await tester.tap(find.text('Compare…'));
    await tester.pumpAndSettle();
    expect(find.text('Wrong password.'), findsOneWidget);
    await tester.enterText(field, 'the old one');
    await tester.tap(find.text('Compare…'));
    await tester.pumpAndSettle();
    expect(tried, ['nope', 'the old one']);
    expect(find.textContaining('This is another vault'), findsOneWidget);

    await tester.pumpWidget(const SizedBox());
    expect(backend.closeMergeCalls, 1, reason: 'lets go of the other key');
  });

  testWidgets('a copy with nothing new is only marked as seen', (tester) async {
    final (backend, app) = await unlocked(tester, platform: 'android');
    backend.fakeCopies = [_file];
    backend.openMergeAnswer = (_, _) => _preview(nothingNew: true);
    await show(tester, app);
    expect(find.byKey(const Key('merge-pick')), findsNothing);
    await tester.tap(find.text('Compare…'));
    await tester.pumpAndSettle();
    expect(backend.merges, hasLength(1), reason: 'the vault has to know it');
    expect(find.textContaining('already has everything'), findsOneWidget);
    expect(find.textContaining('You can delete that copy'), findsOneWidget);
    expect(find.byKey(const Key('merge-run')), findsNothing);
  });

  testWidgets('a copy that is not fully synced must not be deleted', (
    tester,
  ) async {
    final (backend, app) = await unlocked(tester);
    backend.fakeCopies = [_file];
    backend.openMergeAnswer = (_, _) =>
        _preview(complete: false, added: ['new.txt']);
    backend.entries.add(
      FfiEntryInfo(
        id: '0a',
        name: 'photo.jpg',
        size: BigInt.from(100),
        kind: 'image',
        tags: const [],
      ),
    );
    await app.refreshVault();
    final before = app.thumbVersion('0a');
    await show(tester, app);
    await tester.tap(find.text('Compare…'));
    await tester.pumpAndSettle();
    expect(find.textContaining('could not be read in full'), findsOneWidget);
    await tester.tap(find.byKey(const Key('merge-run')));
    await tester.pumpAndSettle();
    expect(find.textContaining('Keep that copy'), findsOneWidget);
    expect(find.textContaining('delete it'), findsNothing);
    expect(app.thumbVersion('0a'), before + 1, reason: 'it may look different');
  });

  testWidgets('a merge that fails after the user left still says so', (
    tester,
  ) async {
    final (backend, app) = await unlocked(tester);
    backend.fakeCopies = [_file];
    backend.openMergeAnswer = (_, _) => _preview(added: ['new.txt']);
    final gate = Completer<void>();
    backend.mergeGate = gate.future;
    backend.onRunMerge = (_, _) => throw _error('io', 'The disk is full.');
    await show(tester, app);
    await tester.tap(find.text('Compare…'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('merge-run')));
    await tester.pump();
    await tester.pumpWidget(const SizedBox());
    gate.complete();
    await tester.pumpAndSettle();
    expect(app.error?.message, 'The disk is full.');
    expect(app.autoLock.isHolding, isFalse);
  });

  testWidgets('thousands of open questions fit on the screen', (tester) async {
    final (backend, app) = await unlocked(tester);
    backend.fakeCopies = [_file];
    final ids = [for (var i = 0; i < 5000; i++) '$i'];
    backend.openMergeAnswer = (_, _) => _preview(
      nothingNew: true,
      unsure: [
        for (final id in ids)
          FfiMergeUnsure(id: id, name: id, size: BigInt.one, isOurs: true),
      ],
    );
    await show(tester, app);
    await tester.tap(find.text('Compare…'));
    await tester.pumpAndSettle();
    expect(find.byType(CheckboxListTile).evaluate().length, lessThan(60));
    await tester.tap(find.byKey(const Key('merge-unsure-all')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('merge-run')));
    await tester.pumpAndSettle();
    expect(backend.merges.single.$1.delete, ids);
  });

  testWidgets('the vault says when a sync app left a conflict copy', (
    tester,
  ) async {
    final (backend, app) = await unlocked(tester);
    final browser = BrowserController(app);
    addTearDown(browser.dispose);
    var opened = 0;
    Future<void> openShell(List<FfiMergeCopy> copies) async {
      backend.fakeCopies = copies;
      await tester.pumpWidget(const SizedBox());
      await tester.pumpWidget(
        MaterialApp(
          theme: buildPyxisTheme(),
          home: VaultShell(
            app: app,
            browser: browser,
            onOpenMerge: () => opened++,
          ),
        ),
      );
      await tester.pumpAndSettle();
    }

    const banner = Key('conflict-copy-banner');
    await openShell(const [_otherVault]);
    expect(find.byKey(banner), findsNothing, reason: 'a folder is no conflict');
    await openShell(const [_file, _otherVault]);
    expect(find.textContaining('1 conflict copy'), findsOneWidget);
    await tester.tap(find.text('Merge…'));
    await tester.pumpAndSettle();
    expect(opened, 1);
    expect(find.byKey(banner), findsNothing);
  });
}
