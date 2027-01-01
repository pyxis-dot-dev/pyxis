import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/media/background_video_thumbnailer.dart';
import 'package:pyxis/media/media_session.dart';
import 'package:pyxis/media/video_controller.dart';
import 'package:pyxis/platform/pyxis_os.dart';
import 'package:pyxis/platform/pyxis_tv.dart';

import 'fake_backend.dart';

class _StubPyxisHandle implements PyxisHandle {
  @override
  Future<void> closePdf({String? docToken}) async {}

  @override
  dynamic noSuchMethod(Invocation invocation) => null;
}

class _NoopVideoController extends PyxisVideoController {
  _NoopVideoController(PyxisHandle handle) : super(handle: handle);

  @override
  Future<void> stopOnLock({bool forgetResumePoints = false}) async {}
}

class _FakeBackgroundThumbnailer implements VideoThumbnailer {
  final List<(String, String?)> calls = [];
  bool nextResult = true;
  int cancelCalls = 0;
  int disposeCalls = 0;

  @override
  Future<bool> generate(String entryId, {String? entryName}) async {
    calls.add((entryId, entryName));
    return nextResult;
  }

  @override
  Future<void> cancelAndStop() async {
    cancelCalls++;
  }

  @override
  Future<void> dispose() async {
    disposeCalls++;
  }
}

class _ImportAddingBackend extends FakePyxisBackend {
  _ImportAddingBackend({super.initialEntries});

  List<FfiEntryInfo> nextImportEntries = const [];
  FfiPendingView? nextPending;
  FfiGrowPendingView? nextPendingGrow;
  FfiEntryInfo? pendingConfirmedEntry;

  FfiAddResult _finishAdd(List<FfiEntryInfo> toAdd) {
    entries = [...entries, ...toAdd];
    return FfiAddResult(
      added: BigInt.from(toAdd.length),
      errors: const [],
      cancelled: false,
      problems: const [],
      needsGrowth: false,
    );
  }

  @override
  Future<FfiAddResult> addFiles({
    required String prefix,
    bool? wipe,
    bool? delete,
  }) async {
    if (nextPending != null || nextPendingGrow != null) {
      final p = nextPending;
      final g = nextPendingGrow;
      nextPending = null;
      nextPendingGrow = null;
      return FfiAddResult(
        added: BigInt.zero,
        errors: const [],
        cancelled: false,
        pending: p,
        pendingGrow: g,
        problems: const [],
        needsGrowth: g != null,
      );
    }
    return _finishAdd(nextImportEntries);
  }

  @override
  Future<FfiAddResult> addFolder({
    required String prefix,
    bool? wipe,
    bool? delete,
  }) async => _finishAdd(nextImportEntries);

  @override
  Future<FfiAddResult> importDropped({
    required String prefix,
    bool? wipe,
    bool? delete,
  }) async => _finishAdd(nextImportEntries);

  @override
  Future<FfiAddResult> importShared({
    required String prefix,
    bool? delete,
  }) async => _finishAdd(nextImportEntries);

  @override
  Future<FfiAddResult> confirmImport({
    required String token,
    required bool wipe,
    bool? delete,
  }) async => _finishAdd(
    pendingConfirmedEntry == null ? const [] : [pendingConfirmedEntry!],
  );

  @override
  Future<FfiAddResult> confirmContainerGrow(String token) async => _finishAdd(
    pendingConfirmedEntry == null ? const [] : [pendingConfirmedEntry!],
  );
}

FfiEntryInfo _entry(String idChar, String name, {String kind = 'video'}) =>
    FfiEntryInfo(
      id: idChar * 32,
      name: name,
      size: BigInt.from(1024),
      kind: kind,
      tags: const [],
    );

void main() {
  tearDown(() {
    debugOverridePyxisOs = null;
    debugPyxisTvOverride = null;
  });

  group('MediaSession video thumbnail fallback chain', () {
    test('primary generateVideoThumb returning true skips libmpv fallback', () async {
      final handle = _StubPyxisHandle();
      final fallback = _FakeBackgroundThumbnailer();
      final primaryCalls = <String>[];
      final ready = <String>[];

      final session = MediaSession(
        handle: handle,
        videoController: _NoopVideoController(handle),
        backgroundThumbnailer: fallback,
        canGenerateVideoThumb: (_) => 'clip.mp4',
        primaryVideoThumbGenerator: (id) async {
          primaryCalls.add(id);
          return true;
        },
        onVideoThumbReady: ready.add,
      );
      addTearDown(session.dispose);

      session.videoThumbs.enqueue('a' * 32);
      await pumpEventQueue();

      expect(primaryCalls, ['a' * 32]);
      expect(fallback.calls, isEmpty);
      expect(ready, ['a' * 32]);
    });

    test('primary returning false falls back to BackgroundVideoThumbnailer (including on pyxisOS)', () async {
      debugOverridePyxisOs = true;
      final handle = _StubPyxisHandle();
      final fallback = _FakeBackgroundThumbnailer()..nextResult = true;
      final primaryCalls = <String>[];
      final ready = <String>[];

      final session = MediaSession(
        handle: handle,
        videoController: _NoopVideoController(handle),
        backgroundThumbnailer: fallback,
        canGenerateVideoThumb: (id) => 'retro.avi',
        primaryVideoThumbGenerator: (id) async {
          primaryCalls.add(id);
          return false;
        },
        onVideoThumbReady: ready.add,
      );
      addTearDown(session.dispose);

      final id = 'b' * 32;
      session.videoThumbs.enqueue(id);
      await pumpEventQueue();

      expect(primaryCalls, [id]);
      expect(fallback.calls, [(id, 'retro.avi')]);
      expect(ready, [id]);
    });

    test('ineligible vault (read-only / remote / TV) skips both primary and fallback', () async {
      final handle = _StubPyxisHandle();
      final fallback = _FakeBackgroundThumbnailer();
      final primaryCalls = <String>[];
      final ready = <String>[];

      final session = MediaSession(
        handle: handle,
        videoController: _NoopVideoController(handle),
        backgroundThumbnailer: fallback,
        canGenerateVideoThumb: (_) => null,
        primaryVideoThumbGenerator: (id) async {
          primaryCalls.add(id);
          return true;
        },
        onVideoThumbReady: ready.add,
      );
      addTearDown(session.dispose);

      session.videoThumbs.enqueue('c' * 32);
      await pumpEventQueue();

      expect(primaryCalls, isEmpty);
      expect(fallback.calls, isEmpty);
      expect(ready, isEmpty);
    });

    test('pausing during primary defers fallback until resume', () async {
      final handle = _StubPyxisHandle();
      final fallback = _FakeBackgroundThumbnailer()..nextResult = true;
      final primaryGate = Completer<bool>();
      final ready = <String>[];
      var primaryAttempts = 0;

      final session = MediaSession(
        handle: handle,
        videoController: _NoopVideoController(handle),
        backgroundThumbnailer: fallback,
        canGenerateVideoThumb: (_) => 'movie.mkv',
        primaryVideoThumbGenerator: (id) {
          primaryAttempts++;
          return primaryAttempts == 1
              ? primaryGate.future
              : Future<bool>.value(false);
        },
        onVideoThumbReady: ready.add,
      );
      addTearDown(session.dispose);

      final id = 'd' * 32;
      session.videoThumbs.enqueue(id);
      expect(primaryAttempts, 1);

      // Foreground player opens while primary is running.
      session.videoThumbs.pause();
      primaryGate.complete(false);
      await pumpEventQueue();

      // Fallback must NOT run while paused; entry stays queued for resume.
      expect(fallback.calls, isEmpty);
      expect(session.videoThumbs.failedCount, 0);
      expect(session.videoThumbs.pendingCount, 1);

      // Foreground player closes -> resumes and runs fallback.
      session.videoThumbs.resume();
      await pumpEventQueue();

      expect(fallback.calls, [(id, 'movie.mkv')]);
      expect(ready, [id]);
    });

    test('onVaultLocked cancels queue and stops background thumbnailer; dispose disposes it', () async {
      final handle = _StubPyxisHandle();
      final fallback = _FakeBackgroundThumbnailer();

      final session = MediaSession(
        handle: handle,
        videoController: _NoopVideoController(handle),
        backgroundThumbnailer: fallback,
        canGenerateVideoThumb: (_) => 'clip.mp4',
        primaryVideoThumbGenerator: (_) => Completer<bool>().future,
      );

      session.videoThumbs.enqueue('e' * 32);
      session.videoThumbs.enqueue('f' * 32);
      expect(session.videoThumbs.pendingCount, 1);

      await session.onVaultLocked();
      expect(session.videoThumbs.pendingCount, 0);
      expect(fallback.cancelCalls, 1);

      await session.dispose();
      expect(fallback.disposeCalls, 1);
    });
  });

  group('Post-import auto-enqueue of newly imported videos', () {
    Future<({
      _ImportAddingBackend backend,
      PyxisAppController app,
      BrowserController browser,
      List<String> enqueued,
    })> createHarness({
      bool readOnly = false,
      bool remote = false,
      bool tv = false,
    }) async {
      debugPyxisTvOverride = tv ? true : null;
      final existingVideo = _entry('0', 'existing.mp4', kind: 'video');
      final backend = _ImportAddingBackend(initialEntries: [existingVideo])
        ..readOnly = readOnly;
      if (remote) {
        backend.remote = FfiRemoteDetails(
          name: 'RemoteVault',
          cachedBytes: BigInt.zero,
          needsPermission: false,
        );
        backend.remoteReadOnly = false;
      }

      final handle = _StubPyxisHandle();
      final enqueued = <String>[];
      late final PyxisAppController app;
      final session = MediaSession(
        handle: handle,
        videoController: _NoopVideoController(handle),
        backgroundThumbnailer: _FakeBackgroundThumbnailer(),
        canGenerateVideoThumb: (id) => app.videoThumbEntryNameIfEligible(id),
        primaryVideoThumbGenerator: (id) async {
          enqueued.add(id);
          return true;
        },
      );
      app = PyxisAppController(backend, mediaSession: session);
      final browser = BrowserController(app);
      addTearDown(() async {
        browser.dispose();
        app.dispose();
        await backend.shutdown();
      });

      if (remote) {
        await app.pickRemoteVault();
      } else {
        await app.pickExistingVault();
      }
      await app.unlockWithPassword('correct-horse-battery');
      return (backend: backend, app: app, browser: browser, enqueued: enqueued);
    }

    test('startAddFiles, startAddFolder, importDropped, startImportShared, confirmPendingImport, and confirmPendingGrow enqueue newly added videos only', () async {
      final h = await createHarness();

      // 1. startAddFiles: adds 1 video + 1 image -> only video enqueued.
      final v1 = _entry('1', 'clip1.mp4', kind: 'video');
      final img = _entry('2', 'photo.jpg', kind: 'image');
      h.backend.nextImportEntries = [v1, img];
      await h.browser.startAddFiles();
      await pumpEventQueue();
      expect(h.enqueued, [v1.id]);

      // 2. startAddFolder: adds 1 video.
      final v2 = _entry('3', 'folder/clip2.mkv', kind: 'video');
      h.backend.nextImportEntries = [v2];
      await h.browser.startAddFolder();
      await pumpEventQueue();
      expect(h.enqueued, [v1.id, v2.id]);

      // 3. importDropped: adds 1 video.
      final v3 = _entry('4', 'dropped.avi', kind: 'video');
      h.backend.nextImportEntries = [v3];
      await h.browser.importDropped();
      await pumpEventQueue();
      expect(h.enqueued, [v1.id, v2.id, v3.id]);

      // 4. startImportShared: adds 1 video.
      final v4 = _entry('5', 'shared.mov', kind: 'video');
      h.backend.nextImportEntries = [v4];
      await h.browser.startImportShared();
      await pumpEventQueue();
      expect(h.enqueued, [v1.id, v2.id, v3.id, v4.id]);

      // 5. Pending wipe confirm -> confirmPendingImport enqueues video.
      final v5 = _entry('6', 'confirmed.mp4', kind: 'video');
      h.backend.nextPending = FfiPendingView(
        token: 'tok-wipe',
        files: BigInt.one,
        bytes: BigInt.from(1024),
        mode: 'wipe',
      );
      h.backend.pendingConfirmedEntry = v5;
      final pendingRes = await h.browser.startAddFiles();
      expect(pendingRes?.pending, isNotNull);
      await h.browser.confirmPendingImport('tok-wipe', wipe: false);
      await pumpEventQueue();
      expect(h.enqueued, [v1.id, v2.id, v3.id, v4.id, v5.id]);

      // 6. Pending grow confirm -> confirmPendingGrow enqueues video.
      final v6 = _entry('7', 'grown.mp4', kind: 'video');
      h.backend.nextPendingGrow = FfiGrowPendingView(
        token: 'tok-grow',
        currentPages: 128,
        proposedPages: 256,
        currentBytes: BigInt.from(32 * 1024 * 1024),
        proposedBytes: BigInt.from(64 * 1024 * 1024),
        extraBytes: BigInt.from(32 * 1024 * 1024),
      );
      h.backend.pendingConfirmedEntry = v6;
      final growRes = await h.browser.startAddFiles();
      expect(growRes?.pendingGrow, isNotNull);
      await h.browser.confirmPendingGrow('tok-grow');
      await pumpEventQueue();
      expect(h.enqueued, [v1.id, v2.id, v3.id, v4.id, v5.id, v6.id]);
    });

    test('read-only, remote, and Android TV vaults never auto-enqueue imported videos', () async {
      final ro = await createHarness(readOnly: true);
      ro.backend.nextImportEntries = [_entry('a', 'ro.mp4')];
      await ro.browser.startAddFiles();
      await pumpEventQueue();
      expect(ro.enqueued, isEmpty);
      expect(ro.app.canAutoGenerateVideoThumbs, isFalse);

      final rem = await createHarness(remote: true);
      rem.backend.nextImportEntries = [_entry('b', 'remote.mp4')];
      await rem.browser.startAddFiles();
      await pumpEventQueue();
      expect(rem.enqueued, isEmpty);
      expect(rem.app.canAutoGenerateVideoThumbs, isFalse);

      final tv = await createHarness(tv: true);
      tv.backend.nextImportEntries = [_entry('c', 'tv.mp4')];
      await tv.browser.startAddFiles();
      await pumpEventQueue();
      expect(tv.enqueued, isEmpty);
      expect(tv.app.canAutoGenerateVideoThumbs, isFalse);
    });
  });
}
