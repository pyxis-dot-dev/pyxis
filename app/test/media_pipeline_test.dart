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
    test('demuxerFormatForName, isTransientDecoderError, and buildFallbackVideoUri behave accurately', () {
      expect(PyxisVideoController.demuxerFormatForName('clip.avi'), equals('avi'));
      expect(PyxisVideoController.demuxerFormatForName('RETRO.AVI'), equals('avi'));
      expect(PyxisVideoController.demuxerFormatForName('VTS_01_1.VOB'), 'mpeg');
      expect(PyxisVideoController.demuxerFormatForName('00001.m2ts'), 'mpegts');
      expect(PyxisVideoController.isDvdVideoName('VTS_01_1.VOB'), isTrue);
      expect(PyxisVideoController.isDvdVideoName('clip.mp4'), isFalse);
      expect(PyxisVideoController.isDvdVideoName(null), isFalse);
      // Disc videos stream in RAM or not at all.
      expect(
        PyxisVideoController.resolveDiscUri('tok/t0', streamProtocolAttached: true),
        'pyxis://disc/tok/t0',
      );
      expect(
        PyxisVideoController.resolveDiscUri('tok/t0', streamProtocolAttached: false),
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

      expect(
        PyxisVideoController.buildFallbackVideoUri(
          'http://127.0.0.1:4321/v/tok/',
          'abcd',
        ),
        'http://127.0.0.1:4321/v/tok/video/abcd',
      );
      expect(
        PyxisVideoController.buildFallbackVideoUri(
          'http://127.0.0.1:4321/v/tok',
          'abcd',
        ),
        'http://127.0.0.1:4321/v/tok/video/abcd',
      );
      expect(
        PyxisVideoController.buildFallbackVideoUri(
          'http://127.0.0.1:4321/v/tok/video/',
          'abcd',
        ),
        'http://127.0.0.1:4321/v/tok/video/abcd',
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
