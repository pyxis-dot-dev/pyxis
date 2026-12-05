import 'dart:async';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/media/media_cache.dart';
import 'package:pyxis/media/media_session.dart';
import 'package:pyxis/media/video_thumb_queue.dart';
import 'package:pyxis/platform/pyxis_loader.dart';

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
      await Future<void>.delayed(Duration.zero);
      expect(ready, ['v1']);
      expect(queue.activeCount, 2);
      expect(queue.pendingCount, 0);

      // Lock cancels remaining completions.
      queue.cancelAll();
      gates[1].complete(true);
      gates[2].complete(true);
      await Future<void>.delayed(Duration.zero);
      expect(ready, ['v1']);
    });
  });

  final hasFfiLib = (Platform.environment['PYXIS_FFI_LIB'] ?? '').isNotEmpty;

  test(
    'Live libmpv mpv_stream_cb_add_ro protocol registration and lock teardown',
    () async {
      await initPyxisBridge();

      final root = await Directory.systemTemp.createTemp('pyxis_mpv_test_');
      final cfgDir = await Directory('${root.path}/cfg').create();
      final vaultDir = await Directory('${root.path}/vault').create();
      final srcDir = await Directory('${root.path}/src').create();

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
        await app.selectFolderPath(path: vaultDir.path);
        await app.createVault(
          password: 'mpv-live-test-password',
          strength: 'low',
          pageSize: 4096,
          pageCount: 64,
        );

        final pngBytes = <int>[
          0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00,
          0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
          0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE,
          0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63,
          0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD,
          0x8D, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
          0x42, 0x60, 0x82,
        ];
        final imgFile = File('${srcDir.path}/sample.png');
        await imgFile.writeAsBytes(pngBytes);
        app.onDragDrop(kind: 'drop', paths: [imgFile.path]);
        await app.importDropped(prefix: '', wipe: false);
        final entryId = (await app.listEntries()).entries.first.id;

        // Populate bounded RAM cache via FFI.
        final cached = await mediaSession.cache.getOrLoad(
          entryId,
          isThumb: false,
          loader: () async => (await app.getImage(id: entryId)).bytes,
        );
        expect(cached, pngBytes);
        expect(mediaSession.cache.fullCount, 1);

        // Register real mpv_stream_cb_add_ro on a live libmpv handle!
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

        // Lock clears RAM cache AND Rust refuses subsequent reads.
        await mediaSession.onVaultLocked();
        await app.lock();
        expect(mediaSession.cache.fullCount, 0);
        expect(cached.every((b) => b == 0), isTrue);

        await expectLater(
          app.getImage(id: entryId),
          throwsA(isA<FfiError>().having((e) => e.code, 'code', 'locked')),
        );
      } finally {
        await mediaSession.dispose();
        await app.shutdown();
        await root.delete(recursive: true);
      }
    },
    skip: !hasFfiLib,
  );
}
