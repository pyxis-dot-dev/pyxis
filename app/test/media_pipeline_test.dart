import 'dart:async';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/media/media_cache.dart';
import 'package:pyxis/media/media_session.dart';
import 'package:pyxis/media/video_controller.dart';
import 'package:pyxis/media/video_thumb_queue.dart';
import 'package:pyxis/platform/pyxis_loader.dart';

import 'ffi_test_helper.dart';

typedef _MpvCreateNative = ffi.Pointer<ffi.Void> Function();
typedef _MpvCreateDart = ffi.Pointer<ffi.Void> Function();
typedef _MpvInitNative = ffi.Int32 Function(ffi.Pointer<ffi.Void>);
typedef _MpvInitDart = int Function(ffi.Pointer<ffi.Void>);
typedef _MpvDestroyNative = ffi.Void Function(ffi.Pointer<ffi.Void>);
typedef _MpvDestroyDart = void Function(ffi.Pointer<ffi.Void>);

void main() {
  group('MediaMemoryCache', () {
    test('evicts least-recently-used entries and zeroes evicted bytes', () {
      final cache = MediaMemoryCache(maxThumbBytes: 10, maxFullBytes: 10);
      final a = Uint8List.fromList([1, 2, 3, 4, 5]);
      final b = Uint8List.fromList([6, 7, 8, 9, 10]);
      final c = Uint8List.fromList([11, 12, 13, 14, 15]);

      cache.put('a', a, isThumb: true);
      cache.put('b', b, isThumb: true);
      // Touch 'a' so 'b' becomes LRU.
      expect(cache.get('a', isThumb: true), isNotNull);

      cache.put('c', c, isThumb: true);
      expect(cache.get('b', isThumb: true), isNull);
      expect(b.every((byte) => byte == 0), isTrue);
      expect(cache.get('a', isThumb: true), isNotNull);
      expect(cache.get('c', isThumb: true), isNotNull);
      expect(cache.currentThumbBytes, 10);
    });

    test('deduplicates concurrent loads and fences stale loads after lock', () async {
      final cache = MediaMemoryCache(maxThumbBytes: 1024, maxFullBytes: 1024);
      final completer = Completer<Uint8List>();
      var calls = 0;

      final f1 = cache.getOrLoad(
        'entry1',
        isThumb: true,
        loader: () {
          calls++;
          return completer.future;
        },
      );
      final f2 = cache.getOrLoad(
        'entry1',
        isThumb: true,
        loader: () {
          calls++;
          return completer.future;
        },
      );
      expect(calls, 1);

      // Lock while in-flight!
      cache.clearOnLock(clearFlutterImageCache: false);
      final lateBytes = Uint8List.fromList([9, 8, 7, 6]);
      completer.complete(lateBytes);

      await expectLater(f1, throwsStateError);
      await expectLater(f2, throwsStateError);
      expect(lateBytes.every((byte) => byte == 0), isTrue);
      expect(cache.thumbCount, 0);
      expect(cache.currentThumbBytes, 0);
    });

    test('clearOnLock wipes all thumbnail and full buffers immediately', () {
      final cache = MediaMemoryCache(maxThumbBytes: 1024, maxFullBytes: 1024);
      final thumb = Uint8List.fromList([1, 2, 3, 4]);
      final full = Uint8List.fromList([5, 6, 7, 8, 9]);

      cache.put('x', thumb, isThumb: true);
      cache.put('x', full, isThumb: false);

      cache.clearOnLock(clearFlutterImageCache: false);

      expect(cache.thumbCount, 0);
      expect(cache.fullCount, 0);
      expect(cache.currentThumbBytes, 0);
      expect(cache.currentFullBytes, 0);
      expect(thumb.every((byte) => byte == 0), isTrue);
      expect(full.every((byte) => byte == 0), isTrue);
    });
  });

  group('PyxisVideoController pure helpers', () {
    test('demuxerFormatForName, isTransientDecoderError, and playbackUri behave accurately', () {
      expect(PyxisVideoController.demuxerFormatForName('clip.avi'), equals('avi'));
      expect(PyxisVideoController.demuxerFormatForName('RETRO.AVI'), equals('avi'));
      expect(PyxisVideoController.demuxerFormatForName('VTS_01_1.VOB'), 'mpeg');
      expect(PyxisVideoController.demuxerFormatForName('00001.m2ts'), 'mpegts');
      expect(PyxisVideoController.demuxerFormatForName('Camcorder.WMV'), 'asf');
      expect(PyxisVideoController.demuxerFormatForName('stream.asf'), 'asf');
      expect(PyxisVideoController.isDvdVideoName('VTS_01_1.VOB'), isTrue);
      expect(PyxisVideoController.isDvdVideoName('clip.mp4'), isFalse);
      expect(PyxisVideoController.isDvdVideoName(null), isFalse);
      // Videos stream in memory or not at all.
      expect(
        PyxisVideoController.playbackUri('abcd', streamProtocolAttached: true),
        'pyxis://abcd',
      );
      expect(
        PyxisVideoController.playbackUri('abcd', streamProtocolAttached: true, discPath: 'tok/t0'),
        'pyxis://disc/tok/t0',
      );
      expect(
        PyxisVideoController.playbackUri('abcd', streamProtocolAttached: false),
        isNull,
      );
      expect(PyxisVideoController.demuxerFormatForName('clip.mp4'), isNull);
      expect(PyxisVideoController.demuxerFormatForName('clip.mkv'), isNull);
      expect(PyxisVideoController.demuxerFormatForName(null), isNull);

      expect(
        PyxisVideoController.isTransientDecoderError('Could not open codec.'),
        isTrue,
      );
      expect(
        PyxisVideoController.isTransientDecoderError('Failed to recognize file format.'),
        isFalse,
      );
    });
  });

  group('VideoThumbQueue', () {
    test('caps concurrency and cancels cleanly on lock', () async {
      var active = 0;
      var peak = 0;
      final gates = <Completer<bool>>[];
      final ready = <String>[];

      final queue = VideoThumbQueue(
        maxConcurrent: 2,
        generator: (id) async {
          active++;
          if (active > peak) peak = active;
          final c = Completer<bool>();
          gates.add(c);
          final ok = await c.future;
          active--;
          return ok;
        },
        onReady: ready.add,
      );

      queue.enqueue('v1');
      queue.enqueue('v2');
      queue.enqueue('v3');
      queue.enqueue('v1'); // duplicate ignored

      expect(peak, 2);
      expect(queue.activeCount, 2);
      expect(queue.pendingCount, 1);

      // Complete first item -> third starts.
      gates[0].complete(true);
      await pumpEventQueue();
      expect(ready, ['v1']);
      expect(queue.activeCount, 2);
      expect(queue.pendingCount, 0);

      // Lock cancels remaining completions.
      queue.cancelAll();
      gates[1].complete(true);
      gates[2].complete(true);
      await pumpEventQueue();
      expect(ready, ['v1']);
    });

    test('defaults to single concurrency to match Rust vidthumb slot', () async {
      var active = 0;
      var peak = 0;
      final gates = <Completer<bool>>[];

      final queue = VideoThumbQueue(
        generator: (id) async {
          active++;
          if (active > peak) peak = active;
          final c = Completer<bool>();
          gates.add(c);
          final ok = await c.future;
          active--;
          return ok;
        },
      );

      queue.enqueue('v1');
      queue.enqueue('v2');
      expect(peak, 1);
      expect(queue.activeCount, 1);
      expect(queue.pendingCount, 1);

      gates[0].complete(true);
      await pumpEventQueue();
      expect(queue.activeCount, 1);
      expect(queue.pendingCount, 0);

      gates[1].complete(true);
      await pumpEventQueue();
      expect(queue.activeCount, 0);
    });

    test('resetFailed retries failed/throwing items without re-running succeeded ones', () async {
      final attempts = <String, int>{};
      final ready = <String>[];
      var failV2 = true;
      var throwV3 = true;

      final queue = VideoThumbQueue(
        generator: (id) async {
          attempts[id] = (attempts[id] ?? 0) + 1;
          if (id == 'v2' && failV2) return false;
          if (id == 'v3' && throwV3) throw StateError('busy');
          return true;
        },
        onReady: ready.add,
      );

      queue.enqueue('v1');
      queue.enqueue('v2');
      queue.enqueue('v3');
      await pumpEventQueue();

      expect(ready, ['v1']);
      expect(queue.failedCount, 2);

      // Duplicates stay suppressed while browsing so failed items don't loop.
      queue.enqueue('v2');
      queue.enqueue('v3');
      await pumpEventQueue();
      expect(attempts['v2'], 1);
      expect(attempts['v3'], 1);

      // After resetFailed, failed entries can be retried; succeeded ones stay seen.
      failV2 = false;
      throwV3 = false;
      final cleared = queue.resetFailed();
      expect(cleared, unorderedEquals(['v2', 'v3']));
      expect(queue.failedCount, 0);

      queue.enqueue('v1'); // already succeeded -> ignored
      queue.enqueue('v2');
      queue.enqueue('v3');
      await pumpEventQueue();

      expect(attempts['v1'], 1);
      expect(attempts['v2'], 2);
      expect(attempts['v3'], 2);
      expect(ready, ['v1', 'v2', 'v3']);
    });

    test('pause and resume keep queued IDs intact and support nested holds', () async {
      final started = <String>[];
      final ready = <String>[];
      final gates = <String, Completer<bool>>{};

      final queue = VideoThumbQueue(
        generator: (id) {
          started.add(id);
          final c = Completer<bool>();
          gates[id] = c;
          return c.future;
        },
        onReady: ready.add,
      );

      expect(queue.isPaused, isFalse);

      // Pause before enqueuing: items wait in pending without starting.
      queue.pause();
      expect(queue.isPaused, isTrue);
      queue.enqueue('v1');
      queue.enqueue('v2');
      queue.enqueue('v1'); // duplicate still deduplicated while paused
      expect(started, isEmpty);
      expect(queue.pendingCount, 2);
      expect(queue.activeCount, 0);

      // Nested pause requires matching resumes before draining.
      queue.pause();
      queue.resume();
      expect(queue.isPaused, isTrue);
      expect(started, isEmpty);

      queue.resume();
      expect(queue.isPaused, isFalse);
      expect(started, ['v1']);
      expect(queue.activeCount, 1);
      expect(queue.pendingCount, 1);

      // Extra resume below zero is a safe no-op.
      queue.resume();
      expect(queue.isPaused, isFalse);

      // Pausing while v1 is in-flight prevents v2 from starting when v1 ends.
      queue.pause();
      gates['v1']!.complete(true);
      await pumpEventQueue();
      expect(ready, ['v1']);
      expect(started, ['v1']);
      expect(queue.activeCount, 0);
      expect(queue.pendingCount, 1);

      // Resuming starts v2.
      queue.resume();
      expect(started, ['v1', 'v2']);
      gates['v2']!.complete(true);
      await pumpEventQueue();
      expect(ready, ['v1', 'v2']);
      expect(queue.activeCount, 0);
      expect(queue.pendingCount, 0);
    });

    test('defer returns an in-flight entry to the front of the queue on pause', () async {
      final started = <String>[];
      final ready = <String>[];
      var deferV1Once = true;

      late final VideoThumbQueue queue;
      queue = VideoThumbQueue(
        generator: (id) async {
          started.add(id);
          if (id == 'v1' && deferV1Once) {
            deferV1Once = false;
            queue.pause();
            queue.defer(id);
            return false;
          }
          return true;
        },
        onReady: ready.add,
      );

      queue.enqueue('v1');
      queue.enqueue('v2');
      await pumpEventQueue();

      expect(queue.isPaused, isTrue);
      expect(queue.failedCount, 0);
      expect(queue.pendingCount, 2);
      expect(ready, isEmpty);

      queue.resume();
      await pumpEventQueue();

      expect(started, ['v1', 'v1', 'v2']);
      expect(ready, ['v1', 'v2']);
      expect(queue.failedCount, 0);
    });

    test('cancelAll while paused clears queue, invalidates in-flight, and preserves pause hold', () async {
      final started = <String>[];
      final ready = <String>[];
      final gates = <String, Completer<bool>>{};

      final queue = VideoThumbQueue(
        generator: (id) {
          started.add(id);
          final c = Completer<bool>();
          gates[id] = c;
          return c.future;
        },
        onReady: ready.add,
      );

      queue.enqueue('v1');
      queue.enqueue('v2');
      expect(started, ['v1']);
      expect(queue.activeCount, 1);
      expect(queue.pendingCount, 1);

      // Pause then cancelAll (e.g. vault locked while video player is open).
      queue.pause();
      queue.cancelAll();
      expect(queue.isPaused, isTrue);
      expect(queue.pendingCount, 0);
      expect(queue.failedCount, 0);

      // Stale in-flight completion is ignored.
      gates['v1']!.complete(true);
      await pumpEventQueue();
      expect(ready, isEmpty);

      // Newly enqueued IDs stay paused until the active hold releases.
      queue.enqueue('v3');
      expect(started, ['v1']);
      expect(queue.pendingCount, 1);

      queue.resume();
      expect(queue.isPaused, isFalse);
      expect(started, ['v1', 'v3']);
      gates['v3']!.complete(true);
      await pumpEventQueue();
      expect(ready, ['v3']);
    });
  });

  final ffiLibPath = resolveTestFfiLibrary();
  final hasFfiLib = ffiLibPath != null;

  test(
    'Live libmpv mpv_stream_cb_add_ro protocol registration and lock teardown',
    () async {
      await initPyxisBridge(libraryPath: ffiLibPath);

      final root = await Directory.systemTemp.createTemp('pyxis_mpv_test_');
      final cfgDir = await Directory('${root.path}/cfg').create();
      final app = createApp(configDir: cfgDir.path, dataDir: cfgDir.path);
      final mediaSession = MediaSession(handle: app);

      ffi.DynamicLibrary? libmpv;
      for (final name in ['libmpv.so.2', 'libmpv.so', 'libmpv.so.1']) {
        try {
          libmpv = ffi.DynamicLibrary.open(name);
          break;
        } catch (_) {}
      }

      try {
        // Populate bounded RAM cache and verify lock clears & zeroes it.
        final probe = Uint8List.fromList([1, 2, 3, 4]);
        mediaSession.cache.put('probe', probe, isThumb: false);
        expect(mediaSession.cache.fullCount, 1);

        // Register real mpv_stream_cb_add_ro on a live libmpv handle.
        if (libmpv != null) {
          final mpvCreate = libmpv.lookupFunction<_MpvCreateNative, _MpvCreateDart>('mpv_create');
          final mpvInit = libmpv.lookupFunction<_MpvInitNative, _MpvInitDart>('mpv_initialize');
          final mpvDestroy = libmpv.lookupFunction<_MpvDestroyNative, _MpvDestroyDart>('mpv_terminate_destroy');
          final addRoAddr = libmpv.lookup<ffi.Void>('mpv_stream_cb_add_ro').address;

          final ctx = mpvCreate();
          expect(ctx.address, isNot(0));
          try {
            expect(mpvInit(ctx), 0);
            // Register once and verify idempotent second call.
            app.attachMpvStreamProtocol(
              mpvHandleAddr: BigInt.from(ctx.address),
              addRoFnAddr: BigInt.from(addRoAddr),
            );
            app.attachMpvStreamProtocol(
              mpvHandleAddr: BigInt.from(ctx.address),
              addRoFnAddr: BigInt.from(addRoAddr),
            );
          } finally {
            mpvDestroy(ctx);
          }
        }

        await mediaSession.onVaultLocked();
        await app.lock();
        expect(mediaSession.cache.fullCount, 0);
        expect(probe.every((b) => b == 0), isTrue);
      } finally {
        await mediaSession.dispose();
        await app.shutdown();
        await root.delete(recursive: true);
      }
    },
    skip: !hasFfiLib,
  );
}
